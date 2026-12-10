package com.appcontrol.pro.v2.platform

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager
import androidx.core.app.NotificationManagerCompat
import com.appcontrol.pro.jni.NativeBridge
import com.appcontrol.pro.privileged.ShizukuManager
import com.appcontrol.pro.v2.data.ApkHasher
import com.appcontrol.pro.v2.data.ApkHashing
import com.appcontrol.pro.v2.data.AppSignalsProvider
import com.appcontrol.pro.v2.data.DevicePostureProvider
import com.appcontrol.pro.v2.data.RustFinding
import com.appcontrol.pro.v2.data.RustScanResult
import com.appcontrol.pro.v2.data.RustScanner
import com.appcontrol.pro.v2.data.db.NotifDayCount
import com.appcontrol.pro.v2.data.db.SnapshotStore
import com.appcontrol.pro.v2.data.db.V2Db
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.engine.ScanThresholds
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * Android implementations of the scan signal providers.
 *
 * v1 audit fixes baked in:
 * - B16: all heavy work (PackageManager harvest, hashing, Rust scan,
 *   NetworkStats queries) runs on Dispatchers.IO/Default, never main.
 * - B17: every provider degrades to empty/null on failure; nothing throws
 *   into the scan engine.
 * - B18: `hasLauncher` is computed directly from PackageManager launcher
 *   queries (v1 defaulted true), and `previousSigningDigest` is populated
 *   from the persisted package snapshot (v1 never populated it).
 */

// ---------------------------------------------------------------------------
// App signals
// ---------------------------------------------------------------------------

class AndroidAppSignalsProvider(
    private val context: Context,
    private val snapshotStore: SnapshotStore,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : AppSignalsProvider {

    override suspend fun signalsFor(apps: List<AppRef>): Map<String, AppSignals> =
        withContext(io) {
            runCatching { collect(apps) }.getOrDefault(emptyMap())
        }

    /**
     * Lightweight change digests for the 15-minute package-diff
     * poll (v2.1.4, Worker M): granted-permission digest + the
     * four special-access flags, WITHOUT the full [collect]
     * harvest (signing certificates, per-permission protection
     * lookups, enumerated AppOps, RoleManager reflection).
     * Digest values are identical to [SnapshotDigests] over
     * full signals — the granted set comes from the same
     * requested-permission flags and the overlay flag from the
     * same AppOps read — so a digest written by a full scan
     * and one read here compare equal when nothing changed.
     */
    suspend fun lightweightDigests(
        apps: List<AppRef>,
    ): Map<String, Pair<String, String>> = withContext(io) {
        runCatching { collectDigests(apps) }.getOrDefault(emptyMap())
    }

    private fun collectDigests(apps: List<AppRef>): Map<String, Pair<String, String>> {
        val pm = context.packageManager
        val accessibilityPkgs = runCatching {
            context.getSystemService(AccessibilityManager::class.java)
                ?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                ?.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
                ?.toSet().orEmpty()
        }.getOrDefault(emptySet())
        val adminPkgs = runCatching {
            context.getSystemService(DevicePolicyManager::class.java)
                ?.activeAdmins?.map { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())
        val listenerPkgs = runCatching {
            NotificationManagerCompat.getEnabledListenerPackages(context)
        }.getOrDefault(emptySet())
        val appOps = context.getSystemService(AppOpsManager::class.java)
        val out = mutableMapOf<String, Pair<String, String>>()
        for (app in apps) {
            val pi = runCatching {
                packageInfo(pm, app.packageName, PackageManager.GET_PERMISSIONS)
            }.getOrNull() ?: continue
            val ai = pi.applicationInfo ?: continue
            val granted = LightweightDigests.grantedFrom(
                pi.requestedPermissions?.toList().orEmpty(),
                pi.requestedPermissionsFlags,
            )
            val overlay = runCatching {
                @Suppress("DEPRECATION")
                appOps?.unsafeCheckOpNoThrow(
                    "android:system_alert_window", ai.uid, app.packageName,
                ) == AppOpsManager.MODE_ALLOWED
            }.getOrDefault("android.permission.SYSTEM_ALERT_WINDOW" in granted)
            out[app.packageName] = LightweightDigests.digestsFor(
                grantedPermissions = granted,
                isDeviceAdminEnabled = app.packageName in adminPkgs,
                isAccessibilityEnabled = app.packageName in accessibilityPkgs,
                isNotificationListenerEnabled = app.packageName in listenerPkgs,
                hasOverlayAccess = overlay,
            )
        }
        return out
    }

    private suspend fun collect(apps: List<AppRef>): Map<String, AppSignals> {
        val pm = context.packageManager
        val accessibilityPkgs = runCatching {
            context.getSystemService(AccessibilityManager::class.java)
                ?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                ?.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
                ?.toSet().orEmpty()
        }.getOrDefault(emptySet())
        val adminPkgs = runCatching {
            context.getSystemService(DevicePolicyManager::class.java)
                ?.activeAdmins?.map { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())
        val listenerPkgs = runCatching {
            NotificationManagerCompat.getEnabledListenerPackages(context)
        }.getOrDefault(emptySet())
        val launcherPkgs = resolveLauncherPackages(pm)
        val defaultSms = runCatching { Telephony.Sms.getDefaultSmsPackage(context) }.getOrNull()
        val defaultDialer = runCatching {
            context.getSystemService(TelecomManager::class.java)?.defaultDialerPackage
        }.getOrNull()
        val defaultLauncher = resolveDefaultLauncher(pm)
        val activeImes = runCatching {
            context.getSystemService(InputMethodManager::class.java)
                ?.enabledInputMethodList?.map { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())
        val previousDigests = runCatching {
            snapshotStore.loadAll().mapValues { it.value.signingDigest }
        }.getOrDefault(emptyMap())
        val appOps = context.getSystemService(AppOpsManager::class.java)

        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
        val out = mutableMapOf<String, AppSignals>()
        for (app in apps) {
            val pi = runCatching { packageInfo(pm, app.packageName, flags) }.getOrNull() ?: continue
            val ai = pi.applicationInfo ?: continue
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
            val overlay = runCatching {
                @Suppress("DEPRECATION")
                appOps?.unsafeCheckOpNoThrow(
                    "android:system_alert_window", ai.uid, app.packageName,
                ) == AppOpsManager.MODE_ALLOWED
            }.getOrDefault("android.permission.SYSTEM_ALERT_WINDOW" in granted)
            // v2.1.4: effective install-packages special access
            // (AppOps), not the manifest grant flag — preinstalled
            // apps carry the flag with the mode off.
            val canInstall = runCatching {
                @Suppress("DEPRECATION")
                appOps?.unsafeCheckOpNoThrow(
                    "android:request_install_packages", ai.uid, app.packageName,
                ) == AppOpsManager.MODE_ALLOWED
            }.getOrDefault(false)
            // v2.1.4 Danger Mode: effective WRITE_SETTINGS
            // ("Modify system settings") special access via its
            // AppOps mode — same effective-state rule as overlay
            // and install-packages above.
            val canWriteSettings = runCatching {
                @Suppress("DEPRECATION")
                appOps?.unsafeCheckOpNoThrow(
                    "android:write_settings", ai.uid, app.packageName,
                ) == AppOpsManager.MODE_ALLOWED
            }.getOrDefault(false)
            // v2.1.4 changeability enumeration (Worker E for
            // Danger Mode): AppOps modes for the full special-
            // access set + enumerated app-ops, and RoleManager
            // holders — real device reads, never manifest flags.
            fun opMode(op: String): Int? = runCatching {
                @Suppress("DEPRECATION")
                appOps?.unsafeCheckOpNoThrow(op, ai.uid, app.packageName)
            }.getOrNull()
            fun opAllowed(op: String): Boolean =
                opMode(op) == AppOpsManager.MODE_ALLOWED
            val appOpModes = buildMap {
                for (op in ENUMERATED_OP_STRINGS) {
                    opMode(op)?.let { put(op, it) }
                }
            }
            val heldRoles = runCatching {
                val roleManager = context.getSystemService(
                    android.app.role.RoleManager::class.java,
                ) ?: return@runCatching emptySet()
                // getRoleHolders is missing from this SDK stub;
                // read it reflectively (public API at runtime).
                val getHolders = roleManager.javaClass.getMethod(
                    "getRoleHolders", String::class.java,
                )
                ENUMERATED_ROLES.filter { role ->
                    runCatching {
                        val holders = getHolders.invoke(roleManager, role)
                            as? List<*>
                        app.packageName in holders.orEmpty()
                    }.getOrDefault(false)
                }.toSet()
            }.getOrDefault(emptySet())
            // v2.1.2 OEM actionability: a granted permission is
            // removable only when its protection level is dangerous
            // (runtime) — signature/privileged permissions have no
            // working toggle. Unknown protection levels stay
            // non-removable (conservative: never promise a fix).
            val removable = granted.filter { perm ->
                runCatching {
                    val info = pm.getPermissionInfo(perm, 0)
                    (info.protection and android.content.pm.PermissionInfo.PROTECTION_MASK_BASE) ==
                        android.content.pm.PermissionInfo.PROTECTION_DANGEROUS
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

            out[app.packageName] = AppSignals(
                packageName = app.packageName,
                grantedPermissions = granted,
                requestedPermissions = requested.toSet(),
                isUpdatedSystemApp = (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0,
                isPersistent = (ai.flags and ApplicationInfo.FLAG_PERSISTENT) != 0,
                removablePermissions = removable - fixed,
                removablePermissionsKnown = true,
                fixedPermissions = fixed,
                canInstallPackages = canInstall,
                canWriteSettings = canWriteSettings,
                hasUsageAccess = opAllowed("android:get_usage_stats"),
                canScheduleExactAlarm = opAllowed("android:schedule_exact_alarm"),
                hasManageExternalStorage = opAllowed("android:manage_external_storage"),
                vpnConsentGranted = opAllowed("android:activate_vpn"),
                heldRoles = heldRoles,
                appOpModes = appOpModes,
                isEnabled = ai.enabled,
                isAccessibilityEnabled = app.packageName in accessibilityPkgs,
                isDeviceAdminEnabled = app.packageName in adminPkgs,
                isNotificationListenerEnabled = app.packageName in listenerPkgs,
                hasOverlayAccess = overlay,
                isDebuggable = (ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
                targetSdk = ai.targetSdkVersion,
                // Direct computation (B18) — never defaulted from stale inventory.
                hasLauncher = app.packageName in launcherPkgs,
                signingDigest = computeSigningDigest(pi),
                signerSubject = computeSignerSubject(pi),
                signingCertSha256s = computeSigningCertSha256s(pi),
                previousSigningDigest = previousDigests[app.packageName]?.takeIf { it.isNotEmpty() },
                sourceDir = ai.sourceDir,
                splitCount = ai.splitSourceDirs?.size ?: 0,
                isDefaultSms = app.packageName == defaultSms,
                isDefaultDialer = app.packageName == defaultDialer,
                isDefaultLauncher = app.packageName == defaultLauncher,
                isActiveIme = app.packageName in activeImes,
            )
        }
        return out
    }

    private fun packageInfo(pm: PackageManager, pkg: String, flags: Int): PackageInfo? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, flags)
        }

    private fun resolveLauncherPackages(pm: PackageManager): Set<String> = runCatching {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, 0)
        }
        resolved.mapNotNull { it.activityInfo?.packageName }.toSet()
    }.getOrDefault(emptySet())

    private fun resolveDefaultLauncher(pm: PackageManager): String? = runCatching {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.resolveActivity(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        resolved?.activityInfo?.packageName
    }.getOrNull()

    private fun computeSigningDigest(pi: PackageInfo): String {
        val info = pi.signingInfo ?: return "unsigned"
        val certs = if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
        val first = certs?.firstOrNull() ?: return "unsigned"
        val digest = MessageDigest.getInstance("SHA-256").digest(first.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }

    /**
     * SHA-256 of every signing certificate (v2.1.2 trusted-apps
     * rule): union of `apkContentsSigners` and
     * `signingCertificateHistory` so a rotated key's history
     * still verifies. Empty when signing info is unreadable —
     * trust then never verifies (fail-safe toward flagging).
     */
    private fun computeSigningCertSha256s(pi: PackageInfo): Set<String> = runCatching {
        val info = pi.signingInfo ?: return emptySet()
        val certs = buildList {
            info.apkContentsSigners?.let { addAll(it) }
            info.signingCertificateHistory?.let { addAll(it) }
        }
        val md = MessageDigest.getInstance("SHA-256")
        certs.map { sig ->
            md.digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }.toSet()
    }.getOrDefault(emptySet())

    /** X.509 subject DN of the first signing certificate ("" when unreadable). */
    private fun computeSignerSubject(pi: PackageInfo): String = runCatching {
        val info = pi.signingInfo ?: return ""
        val certs = if (info.hasMultipleSigners()) {
            info.apkContentsSigners
        } else {
            info.signingCertificateHistory
        }
        val first = certs?.firstOrNull() ?: return ""
        val factory = java.security.cert.CertificateFactory.getInstance("X.509")
        val cert = factory.generateCertificate(
            java.io.ByteArrayInputStream(first.toByteArray()),
        ) as java.security.cert.X509Certificate
        cert.subjectX500Principal.name
    }.getOrDefault("")

    companion object {
        /** AppOps op strings read for the changeability enumeration. */
        val ENUMERATED_OP_STRINGS: List<String> = listOf(
            "android:system_alert_window",
            "android:request_install_packages",
            "android:write_settings",
            "android:get_usage_stats",
            "android:schedule_exact_alarm",
            "android:manage_external_storage",
            "android:activate_vpn",
            "android:run_any_in_background",
            "android:run_in_background",
            "android:post_notification",
            "android:picture_in_picture",
            "android:start_foreground",
        )

        /** RoleManager roles checked for holders. */
        val ENUMERATED_ROLES: List<String> = listOf(
            android.app.role.RoleManager.ROLE_SMS,
            android.app.role.RoleManager.ROLE_DIALER,
            android.app.role.RoleManager.ROLE_HOME,
            android.app.role.RoleManager.ROLE_BROWSER,
            android.app.role.RoleManager.ROLE_ASSISTANT,
            android.app.role.RoleManager.ROLE_EMERGENCY,
            android.app.role.RoleManager.ROLE_CALL_SCREENING,
            android.app.role.RoleManager.ROLE_CALL_REDIRECTION,
        )
    }
}

// ---------------------------------------------------------------------------
// Device posture
// ---------------------------------------------------------------------------

class AndroidDevicePostureProvider(
    private val context: Context,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : DevicePostureProvider {

    override suspend fun posture(): DevicePosture = withContext(io) {
        val adbEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
        val patch = Build.VERSION.SECURITY_PATCH ?: ""
        // Tier-0 extras: another app's VPN active, Private DNS explicitly off.
        val otherVpnActive = runCatching {
            val cm = context.getSystemService(android.net.ConnectivityManager::class.java)
            val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
            val vpnTransport = caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
            val trackingOn = runCatching {
                com.appcontrol.pro.v2.AppGraph.tracking.state.value is
                    com.appcontrol.pro.v2.network.TrackingController.TrackingState.On
            }.getOrDefault(false)
            // Amar's own unified engine (monitoring and/or Global VPN)
            // is "ours": posture-other-vpn must never fire against it
            // (audit G4). LocalVpnService.isRunning covers both egress
            // modes of the single engine.
            val ownVpnRunning = runCatching {
                com.appcontrol.pro.network.LocalVpnService.isRunning
            }.getOrDefault(false)
            ScanThresholds.otherVpnActive(vpnTransport, trackingOn, ownVpnRunning)
        }.getOrDefault(false)
        val privateDnsOff = runCatching {
            Settings.Global.getString(context.contentResolver, "private_dns_mode") == "off"
        }.getOrDefault(false)
        // Screen-lock security (taxonomy WARNING): isDeviceSecure is true
        // only with a PIN/pattern/password (biometrics alone cannot be
        // the sole lock on Android). Unreadable state defaults secure so
        // the check never false-alarms.
        val screenLockSecure = runCatching {
            val keyguard = context.getSystemService(android.app.KeyguardManager::class.java)
            keyguard?.isDeviceSecure ?: true
        }.getOrDefault(true)
        DevicePosture(
            adbEnabled = adbEnabled,
            securityPatch = patch,
            patchAgeDays = ScanThresholds.patchAgeDays(patch, LocalDate.now()),
            buildTags = Build.TAGS ?: "",
            httpProxyConfigured = !System.getProperty("http.proxyHost").isNullOrBlank(),
            sdkInt = Build.VERSION.SDK_INT,
            otherVpnActive = otherVpnActive,
            privateDnsOff = privateDnsOff,
            screenLockSecure = screenLockSecure,
        )
    }
}

// ---------------------------------------------------------------------------
// Rust scanner bridge
// ---------------------------------------------------------------------------

/**
 * Builds the `acp-security` scan request JSON (same shape as v1
 * SecurityScanProvider, with B18 fixes: real has_launcher + populated
 * previous_signing_digest) and parses the `{ok,data,error}` envelope.
 * Runs on Dispatchers.Default (B16). Any native failure degrades to an
 * empty result with an error note (B17) — local rules still run.
 */
class RustScannerImpl(
    private val defaultDispatcher: CoroutineDispatcher = Dispatchers.Default,
) : RustScanner {

    override suspend fun scan(
        apps: List<AppRef>,
        signals: Map<String, AppSignals>,
        posture: DevicePosture,
    ): RustScanResult = withContext(defaultDispatcher) {
        runCatching {
            val requestJson = buildRequestJson(apps, signals, posture)
            val raw = NativeBridge.nativeRunSecurityScan(requestJson)
            parseResponse(raw)
        }.getOrElse { err ->
            RustScanResult(emptyList(), emptyList(), apps.size, err.message ?: "Rust scanner unavailable")
        }
    }

    private fun buildRequestJson(
        apps: List<AppRef>,
        signals: Map<String, AppSignals>,
        posture: DevicePosture,
    ): String {
        val appsArr = JSONArray()
        for (app in apps) {
            val sig = signals[app.packageName]
            appsArr.put(
                JSONObject().apply {
                    put("package_name", app.packageName)
                    put("label", app.label)
                    put("is_system", app.isSystem)
                    put("is_debuggable", sig?.isDebuggable ?: false)
                    put("has_launcher", sig?.hasLauncher ?: app.hasLauncher)
                    put("target_sdk", sig?.targetSdk ?: 0)
                    if (app.installer != null) put("install_source", app.installer)
                    put("signing_digest", sig?.signingDigest ?: "unknown")
                    sig?.previousSigningDigest?.let { put("previous_signing_digest", it) }
                    put("granted_permissions", JSONArray(sig?.grantedPermissions?.sorted() ?: emptyList<String>()))
                    put("exported_unprotected_components", JSONArray())
                    put("component_class_names", JSONArray())
                    put("is_accessibility_enabled", sig?.isAccessibilityEnabled ?: false)
                    put("is_device_admin_enabled", sig?.isDeviceAdminEnabled ?: false)
                    put("is_notification_listener_enabled", sig?.isNotificationListenerEnabled ?: false)
                },
            )
        }
        val deviceObj = JSONObject().apply {
            put("security_patch", posture.securityPatch)
            put("build_tags", posture.buildTags)
            put("adb_enabled", posture.adbEnabled)
            put("active_vpn_present", false)
            put("http_proxy_configured", posture.httpProxyConfigured)
            put("sdk_int", posture.sdkInt)
        }
        return JSONObject().apply {
            put("apps", appsArr)
            put("device", deviceObj)
        }.toString()
    }

    private fun parseResponse(raw: String): RustScanResult {
        val envelope = JSONObject(raw)
        if (!envelope.optBoolean("ok", false)) {
            val error = envelope.optJSONObject("error")?.optString("message")
                ?: envelope.optString("error").ifEmpty { "Rust scanner error" }
            return RustScanResult(emptyList(), emptyList(), 0, error)
        }
        val data = envelope.optJSONObject("data") ?: return RustScanResult(emptyList(), emptyList(), 0, "Empty Rust response")
        val findings = mutableListOf<RustFinding>()
        val findingsArr = data.optJSONArray("findings") ?: JSONArray()
        for (i in 0 until findingsArr.length()) {
            val f = findingsArr.optJSONObject(i) ?: continue
            findings += RustFinding(
                id = f.optString("id"),
                packageName = if (f.isNull("package_name")) null else f.optString("package_name").ifEmpty { null },
                category = f.optString("category"),
                severity = f.optString("severity", "INFO"),
                evidence = f.optString("evidence"),
                remediation = f.optString("remediation"),
            )
        }
        val trackers = mutableListOf<Pair<String, String>>()
        val trackersArr = data.optJSONArray("trackers_detected") ?: JSONArray()
        for (i in 0 until trackersArr.length()) {
            val pair = trackersArr.optJSONArray(i) ?: continue
            if (pair.length() >= 2) trackers += pair.optString(0) to pair.optString(1)
        }
        return RustScanResult(
            findings = findings,
            trackers = trackers,
            appsScanned = data.optInt("apps_scanned", 0),
            error = null,
        )
    }
}

/**
 * Pure digest computation shared by the lightweight diff-poll
 * path (unit-tested for parity with [com.appcontrol.pro.v2.domain.SnapshotDigests]).
 */
object LightweightDigests {

    /** Granted set from requested permissions + grant flags (mirrors collect). */
    fun grantedFrom(requested: List<String>, requestedFlags: IntArray?): Set<String> {
        val granted = mutableSetOf<String>()
        requested.forEachIndexed { idx, perm ->
            if (requestedFlags != null && idx < requestedFlags.size &&
                (requestedFlags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            ) {
                granted += perm
            }
        }
        return granted
    }

    /** (permDigest, flagsDigest) identical to SnapshotDigests over full signals. */
    fun digestsFor(
        grantedPermissions: Set<String>,
        isDeviceAdminEnabled: Boolean,
        isAccessibilityEnabled: Boolean,
        isNotificationListenerEnabled: Boolean,
        hasOverlayAccess: Boolean,
    ): Pair<String, String> =
        com.appcontrol.pro.v2.domain.SnapshotDigests.permDigest(grantedPermissions) to
            listOf(
                isDeviceAdminEnabled,
                isAccessibilityEnabled,
                isNotificationListenerEnabled,
                hasOverlayAccess,
            ).joinToString(",") { if (it) "1" else "0" }
}

// ---------------------------------------------------------------------------
// APK hasher
// ---------------------------------------------------------------------------

/**
 * Hashes the base APK only; split APKs are noted as a v2 limitation.
 *
 * Hash memoization (auto-scan on every open must stay fast): SHA-256 is
 * cached per package keyed by (lastUpdateTime, file length, file mtime) in
 * a small JSON file; an unchanged APK is never re-hashed.
 */
class AndroidApkHasher(
    private val context: Context,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : ApkHasher {

    private val cacheFile: File get() = File(context.filesDir, "apk_hash_cache.json")
    private val cacheLock = Any()
    @Volatile private var cache: MutableMap<String, CacheEntry>? = null

    private data class CacheEntry(val sha256: String, val lastUpdateMs: Long, val length: Long, val mtime: Long)

    override suspend fun sha256OfBaseApk(pkg: String): String? = withContext(io) {
        runCatching {
            val pm = context.packageManager
            val ai = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(pkg, 0)
            }
            val sourceDir = ai.sourceDir ?: return@runCatching null
            val file = File(sourceDir)
            if (!file.isFile || !file.canRead()) return@runCatching null
            val lastUpdateMs = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L)).lastUpdateTime
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0).lastUpdateTime
                }
            }.getOrDefault(0L)
            val cached = synchronized(cacheLock) { loadCache()[pkg] }
            if (cached != null && cached.lastUpdateMs == lastUpdateMs &&
                cached.length == file.length() && cached.mtime == file.lastModified()
            ) {
                return@runCatching cached.sha256
            }
            val sha = ApkHashing.sha256Hex(file)
            synchronized(cacheLock) {
                loadCache()[pkg] = CacheEntry(sha, lastUpdateMs, file.length(), file.lastModified())
                saveCache()
            }
            sha
        }.getOrNull()
    }

    private fun loadCache(): MutableMap<String, CacheEntry> {
        cache?.let { return it }
        val loaded = mutableMapOf<String, CacheEntry>()
        runCatching {
            if (cacheFile.isFile) {
                val json = org.json.JSONObject(cacheFile.readText())
                json.keys().forEach { pkg ->
                    val o = json.optJSONObject(pkg) ?: return@forEach
                    loaded[pkg] = CacheEntry(
                        sha256 = o.optString("sha"),
                        lastUpdateMs = o.optLong("upd"),
                        length = o.optLong("len"),
                        mtime = o.optLong("mt"),
                    )
                }
            }
        }
        cache = loaded
        return loaded
    }

    private fun saveCache() {
        runCatching {
            val json = org.json.JSONObject()
            cache?.forEach { (pkg, e) ->
                json.put(pkg, org.json.JSONObject()
                    .put("sha", e.sha256).put("upd", e.lastUpdateMs)
                    .put("len", e.length).put("mt", e.mtime))
            }
            cacheFile.writeText(json.toString())
        }
    }
}

// ---------------------------------------------------------------------------
// Extended usage signals (feasibility §7 detail)
// ---------------------------------------------------------------------------

/**
 * Extended usage detail for Smart Scan: background/total data split,
 * distinct-vs-event notification rates, wakelock/alarm battery detail.
 * Bulk sources (NetworkStats per UID, dumpsys) are fetched once per scan
 * and cached briefly; every getter fails soft to null (B17).
 */
class AndroidExtendedUsageSignals(
    private val context: Context,
    private val db: V2Db,
    private val shizukuProvider: () -> ShizukuManager?,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    @Volatile
    private var batteryCache: BatteryCache? = null

    /**
     * Single-flight guard (v2.1.4): wakelock/power getters are
     * called many-wide in parallel; without this, every caller
     * on a cold cache launched its own batterystats+alarm
     * dumpsys fetch (up to 16 duplicate heavy fetches).
     */
    private val batteryFetchMutex = kotlinx.coroutines.sync.Mutex()

    private data class BatteryCache(
        val fetchedAtMs: Long,
        val wakelockMinPer24hByUid: Map<Int, Double>,
        val wakeupsPerDayByPkg: Map<String, Double>,
        /** Per-UID attributed power (mAh, since last charge); empty = unavailable. */
        val powerMahByUid: Map<Int, Double> = emptyMap(),
        /** All power-use items summed (apps + device), mAh. */
        val totalPowerMah: Double = 0.0,
        /** Level drop over the stats window, percent points. */
        val dischargePercent: Double? = null,
    )

    /** Batterystats power snapshot for battery-% (v2.1.4). */
    data class BatteryPowerSnapshot(
        val powerMahByUid: Map<Int, Double>,
        val totalPowerMah: Double,
        val dischargePercent: Double?,
    )

    /**
     * Real per-UID power attribution from `dumpsys batterystats`
     * (Shizuku). Null when Shizuku is absent or the checkin
     * output carried no power-use items — the caller then uses
     * the marked estimate path.
     */
    suspend fun batteryPowerSnapshot(): BatteryPowerSnapshot? {
        val cache = batteryDetail()
        if (cache.totalPowerMah <= 0.0 || cache.powerMahByUid.isEmpty()) return null
        return BatteryPowerSnapshot(
            powerMahByUid = cache.powerMahByUid,
            totalPowerMah = cache.totalPowerMah,
            dischargePercent = cache.dischargePercent,
        )
    }

    /** Background + total bytes (7 d) for [uid]; nulls when usage access is missing. */
    suspend fun dataBytes7d(uid: Int): Pair<Long?, Long?> = withContext(io) {
        runCatching { queryDataBytes(uid) }.getOrDefault(null to null)
    }

    private fun queryDataBytes(uid: Int): Pair<Long?, Long?> {
        if (!hasUsageAccess()) return null to null
        val manager = context.getSystemService(NetworkStatsManager::class.java) ?: return null to null
        val end = System.currentTimeMillis()
        val start = end - SEVEN_DAYS_MS
        var bgTotal = 0L
        var fgTotal = 0L
        var sawAny = false
        for (networkType in listOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            for (state in listOf(NetworkStats.Bucket.STATE_DEFAULT, NetworkStats.Bucket.STATE_FOREGROUND)) {
                val bytes = queryStateBytes(manager, networkType, start, end, uid, state) ?: continue
                sawAny = true
                if (state == NetworkStats.Bucket.STATE_DEFAULT) bgTotal += bytes else fgTotal += bytes
            }
        }
        if (!sawAny) return null to null
        return bgTotal to (bgTotal + fgTotal)
    }

    private fun queryStateBytes(
        manager: NetworkStatsManager,
        networkType: Int,
        start: Long,
        end: Long,
        uid: Int,
        state: Int,
    ): Long? = runCatching {
        val stats = manager.queryDetailsForUidTagState(
            networkType, null, start, end, uid, NetworkStats.Bucket.TAG_NONE, state,
        )
        var total = 0L
        val bucket = NetworkStats.Bucket()
        while (stats.hasNextBucket()) {
            stats.getNextBucket(bucket)
            total += bucket.rxBytes + bucket.txBytes
        }
        stats.close()
        total
    }.getOrNull()

    /** Last-used timestamp from UsageStats; null without usage access. */
    suspend fun lastUsedMs(pkg: String): Long? = withContext(io) {
        runCatching {
            if (!hasUsageAccess()) return@runCatching null
            val manager = context.getSystemService(UsageStatsManager::class.java) ?: return@runCatching null
            val end = System.currentTimeMillis()
            val stats = manager.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, end - SEVEN_DAYS_MS, end)
            stats.filter { it.packageName == pkg }.maxOfOrNull { it.lastTimeUsed }?.takeIf { it > 0 }
        }.getOrNull()
    }

    /**
     * (newPerDay, eventsPerDay) from persisted daily buckets over the last
     * 7 days. Rates divide by the number of days with listener coverage
     * (days present in the table within the window, minimum 1), so a
     * listener enabled yesterday is not diluted by six empty days.
     */
    suspend fun notificationRates(pkg: String): Pair<Double?, Double?> {
        val today = LocalDate.now(ZoneId.systemDefault())
        val sinceDay = today.minusDays(6).format(DAY_FORMAT)
        val buckets = runCatching { db.notifCountStore.countsSince(pkg, sinceDay) }
            .getOrDefault(emptyList())
        if (buckets.isEmpty()) return null to null
        return ratesFromBuckets(buckets)
    }

    /**
     * Batch form of [notificationRates] (v2.1.4): one store
     * query for every package instead of one per app.
     */
    suspend fun notificationRatesFor(
        packages: List<String>,
    ): Map<String, Pair<Double?, Double?>> {
        if (packages.isEmpty()) return emptyMap()
        val today = LocalDate.now(ZoneId.systemDefault())
        val sinceDay = today.minusDays(6).format(DAY_FORMAT)
        val all = runCatching { db.notifCountStore.countsSinceAll(sinceDay) }
            .getOrDefault(emptyMap())
        return packages.associateWith { pkg ->
            val buckets = all[pkg].orEmpty()
            if (buckets.isEmpty()) null to null else ratesFromBuckets(buckets)
        }
    }

    suspend fun wakelockMinutesPer24h(uid: Int): Double? =
        batteryDetail().wakelockMinPer24hByUid[uid]

    suspend fun alarmWakeupsPerDay(pkg: String): Double? =
        batteryDetail().wakeupsPerDayByPkg[pkg]

    fun isBatteryWhitelisted(pkg: String): Boolean = runCatching {
        context.getSystemService(PowerManager::class.java)
            ?.isIgnoringBatteryOptimizations(pkg) == true
    }.getOrDefault(false)

    fun hasUsageAccess(): Boolean = runCatching {
        val appOps = context.getSystemService(AppOpsManager::class.java) ?: return false
        @Suppress("DEPRECATION")
        appOps.checkOpNoThrow(
            "android:get_usage_stats",
            android.os.Process.myUid(),
            context.packageName,
        ) == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    private suspend fun batteryDetail(): BatteryCache {
        val now = System.currentTimeMillis()
        batteryCache?.let { if (now - it.fetchedAtMs < ttlFor(it)) return it }
        return batteryFetchMutex.withLock {
            // Re-check under the lock: a concurrent caller may
            // have just fetched while this one waited.
            val lockedNow = System.currentTimeMillis()
            batteryCache?.let {
                if (lockedNow - it.fetchedAtMs < ttlFor(it)) return@withLock it
            }
            val fetched = withContext(io) {
                runCatching { fetchBatteryDetail(lockedNow) }
                    .getOrDefault(BatteryCache(lockedNow, emptyMap(), emptyMap()))
            }
            batteryCache = fetched
            fetched
        }
    }

    /**
     * Refresh cadence (v2.1.4): real batterystats data is
     * cached 5 minutes (it changes slowly); an empty result
     * (Shizuku absent / fetch failed) is cached only briefly
     * so battery figures appear promptly once Shizuku connects
     * instead of staying blank for the full TTL.
     */
    private fun ttlFor(cache: BatteryCache): Long =
        if (cache.wakelockMinPer24hByUid.isEmpty() &&
            cache.powerMahByUid.isEmpty()
        ) {
            BATTERY_EMPTY_CACHE_TTL_MS
        } else {
            BATTERY_CACHE_TTL_MS
        }

    private suspend fun fetchBatteryDetail(nowMs: Long): BatteryCache {
        val shizuku = shizukuProvider() ?: return BatteryCache(nowMs, emptyMap(), emptyMap())
        val batterystats = runCatching {
            shizuku.executeSpec("DUMP_SYS_SERVICE", listOf("batterystats", "--checkin"), 15_000)
        }.getOrNull()
        val alarm = runCatching {
            shizuku.executeSpec("DUMP_SYS_SERVICE", listOf("alarm"), 15_000)
        }.getOrNull()

        val parsed = DumpsysParsers.parseBatterystatsCheckin(batterystats?.stdout)
        val wakelockByUid = parsed.wakelockMsByUid.mapValues { (_, ms) ->
            DumpsysParsers.wakelockMinutesPer24h(ms, parsed.batteryRealtimeMs)
        }
        val uptimeMs = SystemClock.elapsedRealtime()
        val wakeupsByPkg = DumpsysParsers.parseAlarmWakeups(alarm?.stdout)
            .mapValues { (_, wakes) -> DumpsysParsers.wakeupsPerDay(wakes, uptimeMs) }
        return BatteryCache(
            fetchedAtMs = nowMs,
            wakelockMinPer24hByUid = wakelockByUid,
            wakeupsPerDayByPkg = wakeupsByPkg,
            powerMahByUid = parsed.powerMahByUid,
            totalPowerMah = parsed.totalPowerMah,
            dischargePercent = parsed.dischargePercent,
        )
    }

    companion object {
        private const val SEVEN_DAYS_MS: Long = 7L * 24 * 60 * 60 * 1000
        private const val BATTERY_CACHE_TTL_MS: Long = 5L * 60 * 1000
        private const val BATTERY_EMPTY_CACHE_TTL_MS: Long = 15L * 1000
        private val DAY_FORMAT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd")

        /** Pure rate math (unit-tested): totals over covered days. */
        fun ratesFromBuckets(buckets: List<NotifDayCount>): Pair<Double?, Double?> {
            if (buckets.isEmpty()) return null to null
            val coveredDays = buckets.map { it.day }.distinct().size.coerceAtLeast(1)
            val newPerDay = buckets.sumOf { it.newCount }.toDouble() / coveredDays
            val eventsPerDay = buckets.sumOf { it.eventCount }.toDouble() / coveredDays
            return newPerDay to eventsPerDay
        }
    }
}
