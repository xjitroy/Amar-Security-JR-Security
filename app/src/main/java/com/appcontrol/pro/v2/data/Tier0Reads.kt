package com.appcontrol.pro.v2.data

import android.Manifest
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import com.appcontrol.pro.v2.data.db.NotifDayCount
import com.appcontrol.pro.v2.data.db.V2Db
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.BatteryMode
import com.appcontrol.pro.v2.domain.BatteryUnchangeableReason
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.format.DateTimeFormatter

// App-op names for ops whose OPSTR_* constants are not in the public
// SDK stub; checkOpNoThrow takes the op name string directly.
private const val OP_POST_NOTIFICATION = "android:post_notification"
private const val OP_RUN_ANY_IN_BACKGROUND = "android:run_any_in_background"
private const val OP_RUN_IN_BACKGROUND = "android:run_in_background"

/**
 * Tier-0 (Shizuku-free) state reads. Every value here is genuinely readable
 * with normal Android APIs; anything Android does not expose without
 * privilege returns null/unknown rather than a guess.
 */
class Tier0Reads(
    private val context: Context,
    private val db: V2Db,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    /**
     * Per-package "system restricted this app's background use" state
     * (v2.1.3): read from the `RUN_ANY_IN_BACKGROUND` /
     * `RUN_IN_BACKGROUND` app-op modes — the same levers Settings'
     * Restricted battery mode sets. Packages whose ops cannot be
     * read on this device/OEM build are omitted (unknown), never
     * guessed; callers must treat absence as "could not read".
     */
    suspend fun batteryRestricted(packages: List<String>): Map<String, Boolean> =
        withContext(io) {
            val appOps = context.getSystemService(AppOpsManager::class.java)
            val pm = context.packageManager
            packages.mapNotNull { pkg ->
                val uid = runCatching {
                    pm.getApplicationInfo(pkg, 0).uid
                }.getOrNull() ?: return@mapNotNull null
                val runAnyMode = runCatching {
                    appOps?.checkOpNoThrow(
                        OP_RUN_ANY_IN_BACKGROUND,
                        uid,
                        pkg,
                    ) ?: AppOpsManager.MODE_ERRORED
                }.getOrDefault(AppOpsManager.MODE_ERRORED)
                val runInMode = runCatching {
                    appOps?.checkOpNoThrow(
                        OP_RUN_IN_BACKGROUND,
                        uid,
                        pkg,
                    ) ?: AppOpsManager.MODE_ERRORED
                }.getOrDefault(AppOpsManager.MODE_ERRORED)
                BatteryRestrictionResolver.resolve(runAnyMode, runInMode)
                    ?.let { pkg to it }
            }.toMap()
        }

    /** Count of apps in the system "Restricted" battery state (Tier-0 dashboard count). */
    suspend fun batteryRestrictedCount(packages: List<String>): Int =
        batteryRestricted(packages).values.count { it }

    /**
     * Packages currently exempt from battery optimizations
     * (Settings' "Unrestricted" choice), read through the public
     * [PowerManager.isIgnoringBatteryOptimizations] API — no
     * privilege needed (v2.1.4). Together with [batteryRestricted]
     * this lets the No-Shizuku path reflect all three real modes:
     * Restricted → Disable, Unrestricted → Always Allow, otherwise
     * Optimized → Smart.
     */
    suspend fun batteryIgnoringOptimizations(packages: List<String>): Set<String> =
        withContext(io) {
            val power = context.getSystemService(PowerManager::class.java)
            packages.filter { pkg ->
                runCatching { power?.isIgnoringBatteryOptimizations(pkg) == true }
                    .getOrDefault(false)
            }.toSet()
        }

    /**
     * Per-app battery-mode availability without privilege
     * (v2.1.4 action-availability rule): mirrors the gateway's
     * static battery exclusions that public APIs can decide —
     * system UID, persistent apps, device/profile owners, and
     * default home/dialer/SMS/keyboard role holders. Apps with a
     * reason cannot have their mode changed, so the UI offers
     * them no selectors. The fixed-system-exemption exclusion
     * needs the deviceidle whitelist read and stays Shizuku-path
     * only (its probe hides those apps there).
     */
    suspend fun batteryAvailability(apps: List<AppRef>): Map<String, BatteryUnchangeableReason> =
        withContext(io) {
            val pm = context.packageManager
            val roleHolders = batteryRoleHolders()
            val dpm = context.getSystemService(DevicePolicyManager::class.java)
            apps.mapNotNull { app ->
                val info = runCatching {
                    pm.getApplicationInfo(app.packageName, 0)
                }.getOrNull()
                val reason = BatteryAvailabilityResolver.resolve(
                    packageFound = info != null,
                    uid = info?.uid ?: app.uid,
                    persistent = info != null &&
                        (info.flags and ApplicationInfo.FLAG_PERSISTENT) != 0,
                    deviceOrProfileOwner = runCatching {
                        dpm?.isDeviceOwnerApp(app.packageName) == true ||
                            dpm?.isProfileOwnerApp(app.packageName) == true
                    }.getOrDefault(false),
                    roleHolder = app.packageName in roleHolders,
                )
                reason?.let { app.packageName to it }
            }.toMap()
        }

    /**
     * Default home/dialer/SMS/keyboard packages through public
     * APIs only (RoleManager.getRoleHolders is not public; this
     * mirrors the gateway's local fallback resolution).
     */
    private fun batteryRoleHolders(): Set<String> {
        val holders = mutableSetOf<String>()
        val pm = context.packageManager
        runCatching {
            val home = android.content.Intent(android.content.Intent.ACTION_MAIN)
                .addCategory(android.content.Intent.CATEGORY_HOME)
            pm.resolveActivity(home, PackageManager.MATCH_DEFAULT_ONLY)
                ?.activityInfo?.packageName?.let { holders += it }
        }
        runCatching {
            context.getSystemService(android.telecom.TelecomManager::class.java)
                ?.defaultDialerPackage?.let { holders += it }
        }
        runCatching {
            android.provider.Telephony.Sms.getDefaultSmsPackage(context)
                ?.let { holders += it }
        }
        runCatching {
            val ime = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.DEFAULT_INPUT_METHOD,
            )
            ime?.substringBefore('/')?.takeIf { it.isNotBlank() }?.let { holders += it }
        }
        return holders
    }

    /**
     * Notification counts per package over the last [days] days, from the
     * Notification Listener store. True per-app on/off state is NOT readable
     * without privilege; counts (and "no notifications seen") are the honest
     * Tier-0 signal. Returns empty when the listener has no data yet.
     */
    suspend fun notificationCounts(packages: List<String>, days: Int = 7): Map<String, NotifSummary> =
        withContext(io) {
            val since = LocalDate.now().minusDays((days - 1).toLong())
                .format(DateTimeFormatter.ISO_LOCAL_DATE)
            val today = LocalDate.now().format(DateTimeFormatter.ISO_LOCAL_DATE)
            // One batch query for every package (v2.1.4): the
            // per-package loop cost N queries + N dispatcher
            // hops before the list could render its counts.
            val allRows = runCatching { db.notifCountStore.countsSinceAll(since) }
                .getOrDefault(emptyMap())
            packages.mapNotNull { pkg ->
                val rows = allRows[pkg].orEmpty()
                if (rows.isEmpty()) {
                    null
                } else {
                    pkg to NotifSummary(
                        newToday = rows.firstOrNull { it.day == today }?.newCount ?: 0,
                        newInPeriod = rows.sumOf { it.newCount },
                        eventsInPeriod = rows.sumOf { it.eventCount },
                        days = days,
                    )
                }
            }.toMap()
        }

    /** Earliest day the listener recorded anything ("counted since" honesty label). */
    suspend fun notificationCountingSince(): String? =
        runCatching { db.notifCountStore.earliestDay() }.getOrNull()

    /**
     * Per-app notification on/off state readable without Shizuku
     * (v2.1.3): the `POST_NOTIFICATION` app-op mode (the system
     * notification toggle) combined with the Android 13+
     * `POST_NOTIFICATIONS` runtime permission. Apps whose state
     * genuinely cannot be read come back [NotifState.UNKNOWN] with a
     * reason — never a guess.
     */
    suspend fun notificationStates(apps: List<AppRef>): Map<String, NotifStateRead> =
        withContext(io) {
            val appOps = context.getSystemService(AppOpsManager::class.java)
            val pm = context.packageManager
            apps.associate { app ->
                val appOpMode = runCatching {
                    appOps?.checkOpNoThrow(
                        OP_POST_NOTIFICATION,
                        app.uid,
                        app.packageName,
                    ) ?: AppOpsManager.MODE_ERRORED
                }.getOrDefault(AppOpsManager.MODE_ERRORED)
                val targetSdk = runCatching {
                    pm.getApplicationInfo(app.packageName, 0).targetSdkVersion
                }.getOrDefault(0)
                val permissionGranted = if (Build.VERSION.SDK_INT >= 33) {
                    runCatching {
                        pm.checkPermission(
                            Manifest.permission.POST_NOTIFICATIONS,
                            app.packageName,
                        ) == PackageManager.PERMISSION_GRANTED
                    }.getOrNull()
                } else {
                    null
                }
                app.packageName to NotificationStateResolver.resolve(
                    appOpMode = appOpMode,
                    postNotificationsGranted = permissionGranted,
                    targetSdk = targetSdk,
                    sdkInt = Build.VERSION.SDK_INT,
                )
            }
        }
}

/** Notification on/off as readable without privilege. */
enum class NotifState { ON, OFF, UNKNOWN }

/** Why a notification state could not be determined. */
enum class NotifUnknownReason { READ_FAILED, PERMISSION_UNREADABLE }

/** One app's notification-state read; [reason] is set only for UNKNOWN. */
data class NotifStateRead(
    val state: NotifState,
    val reason: NotifUnknownReason? = null,
)

/**
 * Pure notification-state resolution (v2.1.3, unit-tested):
 * - app-op IGNORED (user toggled notifications off) → OFF;
 * - Android 13+ app targeting 33+ without the POST_NOTIFICATIONS
 *   grant → OFF (it cannot post);
 * - app-op ALLOWED / DEFAULT / FOREGROUND with the permission held
 *   (or not required pre-33) → ON;
 * - anything unreadable → UNKNOWN with a reason.
 */
object NotificationStateResolver {

    fun resolve(
        appOpMode: Int,
        postNotificationsGranted: Boolean?,
        targetSdk: Int,
        sdkInt: Int,
    ): NotifStateRead {
        if (appOpMode == AppOpsManager.MODE_IGNORED) {
            return NotifStateRead(NotifState.OFF)
        }
        val permissionRequired = sdkInt >= 33 && targetSdk >= 33
        if (permissionRequired && postNotificationsGranted == false) {
            return NotifStateRead(NotifState.OFF)
        }
        return when (appOpMode) {
            AppOpsManager.MODE_ALLOWED,
            AppOpsManager.MODE_DEFAULT,
            AppOpsManager.MODE_FOREGROUND -> {
                if (permissionRequired && postNotificationsGranted == null) {
                    NotifStateRead(NotifState.UNKNOWN, NotifUnknownReason.PERMISSION_UNREADABLE)
                } else {
                    NotifStateRead(NotifState.ON)
                }
            }
            else -> NotifStateRead(NotifState.UNKNOWN, NotifUnknownReason.READ_FAILED)
        }
    }
}

/**
 * Pure No-Shizuku battery-mode resolution (v2.1.4, unit-tested).
 * Mirrors the Shizuku classification order (restriction wins over
 * the exemption): Restricted → DISABLE; exempt from battery
 * optimizations → ALWAYS_ALLOW; a readable non-restricted state
 * → SMART; otherwise the mode could not be determined (null) and
 * no selector may render as selected.
 */
object Tier0BatteryModeResolver {

    fun resolve(restricted: Boolean?, ignoringOptimizations: Boolean): BatteryMode? = when {
        restricted == true -> BatteryMode.DISABLE
        ignoringOptimizations -> BatteryMode.ALWAYS_ALLOW
        restricted == false -> BatteryMode.SMART
        else -> null
    }
}

/**
 * Pure battery-availability resolution (v2.1.4, unit-tested):
 * the first matching exclusion wins, in the gateway's static
 * order; null means the mode can be changed.
 */
object BatteryAvailabilityResolver {

    fun resolve(
        packageFound: Boolean,
        uid: Int,
        persistent: Boolean,
        deviceOrProfileOwner: Boolean,
        roleHolder: Boolean,
    ): BatteryUnchangeableReason? = when {
        !packageFound -> BatteryUnchangeableReason.PACKAGE_MISSING
        uid < 10_000 -> BatteryUnchangeableReason.SYSTEM_UID
        persistent -> BatteryUnchangeableReason.PERSISTENT
        deviceOrProfileOwner -> BatteryUnchangeableReason.DEVICE_OWNER
        roleHolder -> BatteryUnchangeableReason.ROLE_HOLDER
        else -> null
    }
}

/**
 * Pure battery-restriction resolution (v2.1.3, unit-tested):
 * either background-run op IGNORED → restricted; a readable
 * RUN_ANY_IN_BACKGROUND that is not ignored → not restricted;
 * otherwise the state could not be determined (null).
 */
object BatteryRestrictionResolver {

    fun resolve(runAnyMode: Int, runInMode: Int): Boolean? {
        if (runAnyMode == AppOpsManager.MODE_IGNORED ||
            runInMode == AppOpsManager.MODE_IGNORED
        ) {
            return true
        }
        return when (runAnyMode) {
            AppOpsManager.MODE_ALLOWED,
            AppOpsManager.MODE_DEFAULT,
            AppOpsManager.MODE_FOREGROUND -> false
            else -> null
        }
    }
}

data class NotifSummary(
    val newToday: Int,
    val newInPeriod: Int,
    val eventsInPeriod: Int,
    val days: Int,
) {
    /** Short row label, e.g. "12 notifications today". */
    fun label(): String = when {
        newToday > 0 -> "$newToday notifications today"
        newInPeriod > 0 -> "$newInPeriod notifications in $days days"
        else -> "No notifications in $days days"
    }
}
