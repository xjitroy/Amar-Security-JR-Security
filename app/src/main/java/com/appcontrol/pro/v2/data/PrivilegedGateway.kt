package com.appcontrol.pro.v2.data

import android.app.admin.DevicePolicyManager
import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import com.appcontrol.pro.platform.NotificationCountService
import com.appcontrol.pro.privileged.ShellResult
import com.appcontrol.pro.privileged.ShizukuManager
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.v2.domain.AppOpMode
import com.appcontrol.pro.v2.domain.BatteryMode
import com.appcontrol.pro.v2.domain.BatteryRawState
import com.appcontrol.pro.v2.domain.BgDataState
import com.appcontrol.pro.v2.domain.BulkItemResult
import com.appcontrol.pro.v2.domain.BulkSummary
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.domain.aggregateBulk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

/**
 * Privileged-controls gateway (contracts.md §3). All functions are suspending
 * and run on [Dispatchers.IO]. Every mutating op is verify-after-write:
 * write → readback → compare → [OpResult]. Reads return null for "unknown"
 * (Shizuku disconnected or transport failure) and never fabricate state.
 */
interface PrivilegedGateway {
    val status: StateFlow<ShizukuStatus>
    suspend fun setNotifications(pkg: String, enabled: Boolean): OpResult
    suspend fun readNotificationState(pkg: String): Boolean?
    suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult
    suspend fun readBgDataRestrictedUids(): Set<Int>?
    suspend fun setBatteryMode(pkg: String, mode: BatteryMode): OpResult
    suspend fun readBatteryMode(pkg: String): BatteryMode?
    suspend fun probeBatteryCapability(pkg: String): Boolean
    suspend fun readPrivateDns(): Pair<String?, String?>
    suspend fun setPrivateDns(hostname: String?): OpResult
    suspend fun disableApp(pkg: String): OpResult
    suspend fun enableApp(pkg: String): OpResult
    suspend fun uninstallApp(pkg: String): OpResult
    suspend fun forceStop(pkg: String): OpResult

    /** Dashboard counters: apps with notifications OFF / battery DISABLE. */
    suspend fun countNotificationsOff(): Int
    suspend fun countBatteryDisabled(): Int

    /**
     * Package sets behind the counters (v2.1.3): the dashboard
     * intersects these with the listable/controllable app set so its
     * counts agree with the control screens (obscure system
     * components and Shizuku itself are never counted).
     */
    suspend fun notificationsOffPackages(): Set<String> = emptySet()
    suspend fun batteryDisabledPackages(): Set<String> = emptySet()
}

/**
 * Additive controls surface required by the v2 brief beyond contracts §3:
 * Data-Saver-aware data state, raw battery levers, bulk helpers with
 * progress, DNS restore primitives, and Smart Run support ops.
 */
interface ExtendedPrivilegedGateway : PrivilegedGateway {
    /** True once live state has been loaded after the latest Shizuku connect (audit B1). */
    val liveStateReady: StateFlow<Boolean>

    /** Forces a live-state reload (feature screens call this on open — audit B4/B12). */
    suspend fun refreshLiveState()

    suspend fun readBgDataState(uid: Int): BgDataState?
    suspend fun readDataSaverEnabled(): Boolean?
    suspend fun readBatteryRawState(pkg: String): BatteryRawState?

    /** Raw battery state recorded before the first v2 change to [pkg], if any. */
    fun lastPriorBatteryState(pkg: String): BatteryRawState?

    suspend fun readStandbyBucket(pkg: String): Int?

    /** Other packages sharing [pkg]'s UID (uid-level ops affect them too). */
    suspend fun sharedUidSiblings(pkg: String): List<String>

    /** Why [pkg] is statically excluded from battery control, or null when it may be probed. */
    suspend fun staticExclusionReason(pkg: String): String?

    fun invalidateCapabilityCache()

    suspend fun setPrivateDnsOff(): OpResult

    /** Restores an exact (mode, specifier) pair; used for DNS auto-revert. Null mode → Automatic. */
    suspend fun setPrivateDnsRaw(mode: String?, specifier: String?): OpResult

    /** Like [readPrivateDns] but returns null on transport failure instead of an ambiguous pair. */
    suspend fun readPrivateDnsStrict(): Pair<String?, String?>?

    suspend fun installExisting(pkg: String): OpResult

    /**
     * Revokes runtime permissions (v2.1.2 OEM "Remove permission"):
     * `pm revoke` per permission, then readback — Success only
     * when every permission reads back denied.
     */
    suspend fun revokePermissions(pkg: String, permissions: List<String>): OpResult

    /**
     * Grants runtime permissions back (v2.1.4 Danger Mode
     * restore): `pm grant` per permission, then readback —
     * Success only when every permission reads back granted.
     * Mirror of [revokePermissions].
     */
    suspend fun grantPermissions(pkg: String, permissions: List<String>): OpResult

    /**
     * Sets a special-access appop (overlay / install packages)
     * allowed or not, with readback (v2.1.4). Only appop-backed
     * special access is auto-changeable; accessibility and
     * notification-listener access stay guided.
     */
    suspend fun setSpecialAccess(pkg: String, permission: String, allowed: Boolean): OpResult

    /**
     * Sets one AppOps mode by op string (v2.1.4 changeability
     * enumeration execution): package-mode write, uid-mode
     * retry, readback — Success only when the readback
     * confirms. Covers every appop-backed surface (special
     * access, VPN consent, background ops).
     */
    suspend fun setAppOpMode(pkg: String, op: String, allowed: Boolean): OpResult

    suspend fun roleHolders(role: String): List<String>
    suspend fun removeActiveAdmin(component: ComponentName): OpResult
    suspend fun grantUsageStatsOp(): OpResult

    /**
     * Sets "Open supported links" link handling for one app
     * (v2.1.4 Danger Mode): `pm set-app-links-allowed` on
     * Android 12+, legacy `pm set-app-link` on Android 11.
     * Readback via DomainVerificationManager (12+) or
     * `pm get-app-link` (11) — Success only when the readback
     * confirms. Apps without app links read back Unverified.
     */
    suspend fun setAppLinksAllowed(pkg: String, allowed: Boolean): OpResult

    /** Current link-handling state; null = no app links / unreadable. */
    suspend fun readAppLinksAllowed(pkg: String): Boolean?

    /**
     * Enables/disables [components] of [pkg] in the
     * `enabled_accessibility_services` secure setting
     * (v2.1.4 Danger Mode), readback-verified against the
     * setting itself. Other apps' services are preserved.
     */
    suspend fun setAccessibilityEnabled(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
    ): OpResult

    /**
     * Enables/disables [components] of [pkg] in the
     * `enabled_notification_listeners` secure setting
     * (v2.1.4 Danger Mode), readback-verified. Other apps'
     * listeners are preserved.
     */
    suspend fun setNotificationListenerEnabled(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
    ): OpResult

    suspend fun setNotificationsBulk(
        pkgs: List<String>,
        enabled: Boolean,
        onProgress: ((done: Int, total: Int, pkg: String) -> Unit)? = null,
    ): BulkSummary

    suspend fun setBgDataBulk(
        uidByPkg: Map<String, Int>,
        restricted: Boolean,
        onProgress: ((done: Int, total: Int, pkg: String) -> Unit)? = null,
    ): BulkSummary

    suspend fun setBatteryModesBulk(
        targets: Map<String, BatteryMode>,
        onProgress: ((done: Int, total: Int, pkg: String) -> Unit)? = null,
    ): BulkSummary
}

/**
 * Shizuku-backed [ExtendedPrivilegedGateway].
 *
 * Audit-driven behavior:
 * - B1: on every transition to Connected, live state is (re)loaded and
 *   [liveStateReady] flips true; disconnected reads return null, never
 *   stale values presented as truth.
 * - B3: appops parsing handles `Uid mode:` lines (see [Parsers]).
 * - B8: write results treat `Failure`/`Error:` output as failure even on
 *   exit code 0, in addition to readback verification.
 * - B12: every write live-reads the current state first and records the
 *   true prior battery state before the first change.
 * - B4: list-type reads are cached with a 60 s TTL; writes invalidate.
 */
class ShizukuPrivilegedGateway(
    private val context: Context,
    private val shizukuManager: ShizukuManager,
) : ExtendedPrivilegedGateway {

    override val status: StateFlow<ShizukuStatus> = shizukuManager.status

    private val _liveStateReady = MutableStateFlow(false)
    override val liveStateReady: StateFlow<Boolean> = _liveStateReady.asStateFlow()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val cacheMutex = Mutex()

    private data class Cached<T>(val value: T, val atMs: Long) {
        fun fresh(nowMs: Long): Boolean = nowMs - atMs < CACHE_TTL_MS
    }

    private var netPolicyCache: Cached<NetPolicySnapshot>? = null
    private var whitelistCache: Cached<Parsers.WhitelistParse>? = null
    private var disabledCache: Cached<Set<String>>? = null
    private val postNotifGrantedCache = ConcurrentHashMap<String, Cached<Boolean?>>()

    private data class NetPolicySnapshot(
        val blacklist: Set<Int>,
        val whitelist: Set<Int>,
        val dataSaverEnabled: Boolean?,
    )

    private data class CapabilityEntry(val capable: Boolean, val atMs: Long)

    private val capabilityCache = ConcurrentHashMap<String, CapabilityEntry>()
    private val priorBatteryStates = ConcurrentHashMap<String, BatteryRawState>()

    /** Single-flight guard for [refreshLiveState] (v2.1.4 Worker L). */
    private val liveRefreshMutex = Mutex()

    init {
        // B1: (re)load live state the moment Shizuku connects; drop readiness
        // on disconnect so screens never render stale nulls as truth.
        // Edge-guarded (v2.1.4 Worker L): react only to settled
        // connected-ness changes — Connecting emissions (stage /
        // attempt updates) never retrigger the prefetch, and a
        // reconnect inside the manager's grace window (published
        // state never left Connected) triggers nothing at all.
        scope.launch {
            var lastConnected: Boolean? = null
            shizukuManager.status.collect { status ->
                val connected = when (status) {
                    is ShizukuStatus.Connected -> true
                    is ShizukuStatus.Connecting -> lastConnected ?: false
                    else -> false
                }
                if (connected == lastConnected) return@collect
                lastConnected = connected
                if (connected) {
                    refreshLiveState()
                } else {
                    _liveStateReady.value = false
                }
            }
        }
    }

    override suspend fun refreshLiveState() {
        if (!isConnected()) {
            _liveStateReady.value = false
            return
        }
        // Single-flight: concurrent connect edges share one
        // prefetch instead of stacking privileged reads.
        if (!liveRefreshMutex.tryLock()) return
        try {
            // Prefetch the list-type state feature screens need; individual
            // failures stay null-honest and are retried on the next read.
            runCatching { readNetPolicySnapshot(forceRefresh = true) }
            runCatching { readWhitelist(forceRefresh = true) }
            runCatching { readDisabledPackages(forceRefresh = true) }
            _liveStateReady.value = isConnected()
        } finally {
            liveRefreshMutex.unlock()
        }
    }

    // -----------------------------------------------------------------------
    // Notifications
    // -----------------------------------------------------------------------

    override suspend fun setNotifications(pkg: String, enabled: Boolean): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            // B12: live-read the true prior state before writing.
            val prior = readNotificationState(pkg)

            var pmFailure: String? = null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val pmResult = exec(
                    if (enabled) "GRANT_RUNTIME_PERMISSION" else "REVOKE_RUNTIME_PERMISSION",
                    listOf(if (enabled) "grant" else "revoke", pkg, POST_NOTIFICATIONS_PERMISSION),
                )
                val failure = Parsers.writeFailureReason(
                    pmResult.stdout, pmResult.stderr, pmResult.exitCode, pmResult.timedOut,
                )
                // Apps that never declared POST_NOTIFICATIONS reject grant/revoke
                // harmlessly; the uid appop below is the reliable switch.
                if (failure != null && !isTolerablePermissionFailure(failure)) {
                    pmFailure = failure
                }
            }

            val appopResult = exec(
                "SET_APP_OP_MODE",
                listOf(
                    "appops", "set", "--uid", pkg, OP_POST_NOTIFICATION,
                    if (enabled) "allow" else "ignore",
                ),
            )
            val appopFailure = Parsers.writeFailureReason(
                appopResult.stdout, appopResult.stderr, appopResult.exitCode, appopResult.timedOut,
            )
            if (appopFailure != null && pmFailure != null) {
                return@withContext OpResult.Failed(
                    "Could not change notifications: $appopFailure",
                )
            }

            invalidatePostNotifCache(pkg)
            val after = readNotificationState(pkg) ?: return@withContext OpResult.Unverified
            if (after == enabled) {
                OpResult.Success
            } else {
                OpResult.Failed(
                    "Notifications are still ${if (after) "on" else "off"} " +
                        "after the change" +
                        (pmFailure?.let { "; the permission change also failed" } ?: ""),
                )
            }
        }

    override suspend fun readNotificationState(pkg: String): Boolean? =
        withContext(Dispatchers.IO) {
            // B2: state comes from the appop read, never checkPermission alone.
            val mode = readAppOp(pkg, OP_POST_NOTIFICATION) ?: return@withContext null
            when (mode) {
                AppOpMode.IGNORE, AppOpMode.DENY -> false
                AppOpMode.ALLOW, AppOpMode.FOREGROUND -> true
                AppOpMode.DEFAULT, AppOpMode.UNKNOWN -> {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                        true
                    } else {
                        // Appop is default: the runtime permission decides.
                        // Cross-check dumpsys package only in this ambiguous case.
                        when (val granted = readPostNotificationsGranted(pkg)) {
                            is GrantedRead.Known -> granted.granted ?: true
                            GrantedRead.TransportFailed -> null
                        }
                    }
                }
            }
        }

    override suspend fun setNotificationsBulk(
        pkgs: List<String>,
        enabled: Boolean,
        onProgress: ((done: Int, total: Int, pkg: String) -> Unit)?,
    ): BulkSummary = withContext(Dispatchers.IO) {
        shizukuManager.awaitConnected()
        val items = mutableListOf<BulkItemResult>()
        pkgs.forEachIndexed { index, pkg ->
            val result = runCatching { setNotifications(pkg, enabled) }
                .getOrElse {
                    Log.w(TAG, "Privileged operation failed", it)
                    OpResult.Failed("Something went wrong. Try again.")
                }
            items.add(BulkItemResult(pkg, result))
            onProgress?.invoke(index + 1, pkgs.size, pkg)
        }
        if (!enabled) {
            // Already-posted notifications survive an appop block; clear them
            // for the apps that verified OFF (feasibility §1). Best-effort:
            // the listener may not be bound.
            val silenced = items.filter { it.result.succeeded }.map { it.packageName }
            if (silenced.isNotEmpty()) {
                val cancelled = runCatching {
                    NotificationCountService.cancelActiveForPackages(silenced.toSet())
                }.getOrDefault(0)
                Log.i(TAG, "Bulk notifications OFF: cancelled $cancelled active notifications")
            }
        }
        aggregateBulk(items)
    }

    // -----------------------------------------------------------------------
    // Background data (metered networks only — feasibility §2)
    // -----------------------------------------------------------------------

    override suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            // B12: live-read before writing so the prior state is true.
            readNetPolicySnapshot(forceRefresh = true)
            val result = exec(
                "SET_NET_POLICY_UID",
                listOf(
                    "netpolicy", if (restricted) "add" else "remove",
                    "restrict-background-blacklist", uid.toString(),
                ),
            )
            Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }

            val snapshot = readNetPolicySnapshot(forceRefresh = true)
                ?: return@withContext OpResult.Unverified
            if ((uid in snapshot.blacklist) == restricted) {
                OpResult.Success
            } else {
                OpResult.Failed(
                    "The background-data change did not take effect.",
                )
            }
        }

    override suspend fun readBgDataRestrictedUids(): Set<Int>? =
        withContext(Dispatchers.IO) { readNetPolicySnapshot()?.blacklist }

    override suspend fun readBgDataState(uid: Int): BgDataState? =
        withContext(Dispatchers.IO) {
            val snapshot = readNetPolicySnapshot() ?: return@withContext null
            when {
                uid in snapshot.blacklist -> BgDataState.RESTRICTED
                snapshot.dataSaverEnabled == null -> null // cannot distinguish Allowed vs Data Saver
                snapshot.dataSaverEnabled && uid !in snapshot.whitelist ->
                    BgDataState.RESTRICTED_BY_DATA_SAVER
                else -> BgDataState.ALLOWED
            }
        }

    override suspend fun readDataSaverEnabled(): Boolean? =
        withContext(Dispatchers.IO) { readNetPolicySnapshot()?.dataSaverEnabled }

    override suspend fun setBgDataBulk(
        uidByPkg: Map<String, Int>,
        restricted: Boolean,
        onProgress: ((done: Int, total: Int, pkg: String) -> Unit)?,
    ): BulkSummary = withContext(Dispatchers.IO) {
        shizukuManager.awaitConnected()
        val items = mutableListOf<BulkItemResult>()
        uidByPkg.entries.forEachIndexed { index, (pkg, uid) ->
            val result = runCatching { setBgDataRestricted(uid, restricted) }
                .getOrElse {
                    Log.w(TAG, "Privileged operation failed", it)
                    OpResult.Failed("Something went wrong. Try again.")
                }
            items.add(BulkItemResult(pkg, result))
            onProgress?.invoke(index + 1, uidByPkg.size, pkg)
        }
        aggregateBulk(items)
    }

    // -----------------------------------------------------------------------
    // Background battery (3 modes — feasibility §3)
    // -----------------------------------------------------------------------

    override suspend fun setBatteryMode(pkg: String, mode: BatteryMode): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            // B12: record the true prior state before the first change.
            val prior = readBatteryRawState(pkg)
                ?: return@withContext OpResult.Failed("Could not read the current battery setting.")
            priorBatteryStates.putIfAbsent(pkg, prior)

            val failures = mutableListOf<String>()
            when (mode) {
                BatteryMode.DISABLE -> {
                    setBatteryAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND, AppOpMode.IGNORE)
                        ?.let(failures::add)
                    if (failures.isNotEmpty()) {
                        return@withContext OpResult.Failed(failures.first())
                    }
                    setBatteryAppOp(pkg, OP_RUN_IN_BACKGROUND, AppOpMode.IGNORE)
                        ?.let { Log.w(TAG, "RUN_IN_BACKGROUND write for $pkg: $it") }
                    setStandbyBucket(pkg, "restricted")
                        ?.let { Log.w(TAG, "Bucket write for $pkg: $it") }
                    removeFromWhitelist(pkg)
                }
                BatteryMode.SMART -> {
                    setBatteryAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND, AppOpMode.DEFAULT)
                        ?.let(failures::add)
                    setBatteryAppOp(pkg, OP_RUN_IN_BACKGROUND, AppOpMode.DEFAULT)
                        ?.let(failures::add)
                    if (failures.isNotEmpty()) {
                        return@withContext OpResult.Failed(failures.first())
                    }
                    // Bucket stays system-managed in Smart mode (feasibility §3).
                    removeFromWhitelist(pkg)
                }
                BatteryMode.ALWAYS_ALLOW -> {
                    setBatteryAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND, AppOpMode.ALLOW)
                        ?.let(failures::add)
                    setBatteryAppOp(pkg, OP_RUN_IN_BACKGROUND, AppOpMode.ALLOW)
                        ?.let(failures::add)
                    if (failures.isNotEmpty()) {
                        return@withContext OpResult.Failed(failures.first())
                    }
                    setStandbyBucket(pkg, "active")
                        ?.let { Log.w(TAG, "Bucket write for $pkg: $it") }
                    addToWhitelist(pkg)?.let(failures::add)
                    if (failures.isNotEmpty()) {
                        return@withContext OpResult.Failed(failures.first())
                    }
                }
            }

            val after = readBatteryRawState(pkg) ?: return@withContext OpResult.Unverified
            verifyBatteryMode(pkg, mode, after)
        }

    override suspend fun readBatteryMode(pkg: String): BatteryMode? =
        withContext(Dispatchers.IO) {
            val raw = readBatteryRawState(pkg) ?: return@withContext null
            Parsers.classifyBatteryMode(raw.runAnyInBackground, raw.runInBackground, raw.whitelisted)
        }

    override suspend fun readBatteryRawState(pkg: String): BatteryRawState? =
        withContext(Dispatchers.IO) {
            val runAny = readAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND) ?: return@withContext null
            val runIn = readAppOp(pkg, OP_RUN_IN_BACKGROUND) ?: return@withContext null
            val bucket = readStandbyBucket(pkg)
            val whitelist = readWhitelist()
            val whitelistedBySystem = whitelist?.isSystemEntry(pkg) == true
            val whitelisted = isIgnoringBatteryOptimizations(pkg)
                ?: whitelist?.contains(pkg)
                ?: return@withContext null
            BatteryRawState(
                runAnyInBackground = runAny,
                runInBackground = runIn,
                standbyBucket = bucket,
                whitelisted = whitelisted,
                whitelistedBySystem = whitelistedBySystem,
            )
        }

    override fun lastPriorBatteryState(pkg: String): BatteryRawState? = priorBatteryStates[pkg]

    override suspend fun readStandbyBucket(pkg: String): Int? =
        withContext(Dispatchers.IO) {
            val result = exec("READ_STANDBY_BUCKET", listOf("get-standby-bucket", pkg))
            if (result.exitCode != 0 || result.timedOut) return@withContext null
            Parsers.parseStandbyBucket(result.stdout)
        }

    override suspend fun probeBatteryCapability(pkg: String): Boolean =
        withContext(Dispatchers.IO) {
            val cached = capabilityCache[pkg]
            if (cached != null && System.currentTimeMillis() - cached.atMs < CAPABILITY_TTL_MS) {
                return@withContext cached.capable
            }
            if (staticExclusionReason(pkg) != null) {
                capabilityCache[pkg] = CapabilityEntry(false, System.currentTimeMillis())
                return@withContext false
            }
            if (!shizukuManager.awaitConnected()) return@withContext false

            val current = readAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND)
                ?: return@withContext false // transport failure: do not cache
            val opposite = if (current == AppOpMode.IGNORE) AppOpMode.ALLOW else AppOpMode.IGNORE

            // Opposite-write → readback → restore (feasibility §4). Writing the
            // current value would prove nothing against a silently-ignored write.
            setBatteryAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND, opposite)
            val afterWrite = readAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND)
            val capable = afterWrite == opposite

            val restoreMode = if (current == AppOpMode.UNKNOWN) AppOpMode.DEFAULT else current
            setBatteryAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND, restoreMode)
            val afterRestore = readAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND)
            if (afterRestore != restoreMode) {
                // One retry; a failed restore leaves the app flipped, so try hard.
                setBatteryAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND, restoreMode)
                val retry = readAppOp(pkg, OP_RUN_ANY_IN_BACKGROUND)
                if (retry != restoreMode) {
                    Log.e(TAG, "Capability probe restore failed for $pkg (wanted $restoreMode, got $retry)")
                    capabilityCache[pkg] = CapabilityEntry(false, System.currentTimeMillis())
                    return@withContext false
                }
            }

            capabilityCache[pkg] = CapabilityEntry(capable, System.currentTimeMillis())
            capable
        }

    override suspend fun staticExclusionReason(pkg: String): String? =
        withContext(Dispatchers.IO) {
            when {
                pkg == context.packageName -> "Amar Security itself"
                pkg in HARDCODED_EXCLUSIONS -> "Protected system component"
                else -> {
                    val pm = context.packageManager
                    val uid = runCatching { pm.getPackageUid(pkg, 0) }.getOrNull()
                        ?: return@withContext "Package not found"
                    when {
                        uid < 10_000 -> "System UID ($uid)"
                        isPersistent(pkg) -> "Persistent system app"
                        isDeviceOrProfileOwner(pkg) -> "Device/profile owner app"
                        pkg in runtimeRoleHolders() -> "Default phone app (home/dialer/SMS/keyboard)"
                        readWhitelist()?.isSystemEntry(pkg) == true ->
                            "Fixed battery exemption (system whitelist)"
                        readStandbyBucket(pkg) == BUCKET_EXEMPTED ->
                            "Exempt from standby control"
                        else -> null
                    }
                }
            }
        }

    override fun invalidateCapabilityCache() {
        capabilityCache.clear()
    }

    override suspend fun setBatteryModesBulk(
        targets: Map<String, BatteryMode>,
        onProgress: ((done: Int, total: Int, pkg: String) -> Unit)?,
    ): BulkSummary = withContext(Dispatchers.IO) {
        shizukuManager.awaitConnected()
        val items = mutableListOf<BulkItemResult>()
        targets.entries.forEachIndexed { index, (pkg, mode) ->
            val result = runCatching { setBatteryMode(pkg, mode) }
                .getOrElse {
                    Log.w(TAG, "Privileged operation failed", it)
                    OpResult.Failed("Something went wrong. Try again.")
                }
            items.add(BulkItemResult(pkg, result))
            onProgress?.invoke(index + 1, targets.size, pkg)
        }
        aggregateBulk(items)
    }

    // -----------------------------------------------------------------------
    // Private DNS
    // -----------------------------------------------------------------------

    override suspend fun readPrivateDns(): Pair<String?, String?> =
        readPrivateDnsStrict() ?: Pair(null, null)

    override suspend fun readPrivateDnsStrict(): Pair<String?, String?>? =
        withContext(Dispatchers.IO) {
            val modeResult = exec("READ_PRIVATE_DNS", listOf("get", "global", "private_dns_mode"))
            if (modeResult.exitCode != 0 || modeResult.timedOut) return@withContext null
            val specResult = exec("READ_PRIVATE_DNS", listOf("get", "global", "private_dns_specifier"))
            if (specResult.exitCode != 0 || specResult.timedOut) return@withContext null
            Pair(parseSettingsValue(modeResult.stdout), parseSettingsValue(specResult.stdout))
        }

    override suspend fun setPrivateDns(hostname: String?): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            if (hostname == null) {
                // Automatic: opportunistic mode; specifier kept for one-tap retry.
                return@withContext writePrivateDnsMode("opportunistic", expectedSpecifier = null)
            }
            if (!Parsers.isValidDnsHostname(hostname)) {
                return@withContext OpResult.Failed("That DNS hostname is not valid: $hostname")
            }
            // Specifier FIRST, then mode (feasibility §5): never enter strict
            // mode with a stale specifier.
            val specResult = exec(
                "SET_PRIVATE_DNS",
                listOf("put", "global", "private_dns_specifier", hostname),
            )
            Parsers.writeFailureReason(specResult.stdout, specResult.stderr, specResult.exitCode, specResult.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }
            writePrivateDnsMode("hostname", expectedSpecifier = hostname)
        }

    override suspend fun setPrivateDnsOff(): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            writePrivateDnsMode("off", expectedSpecifier = null)
        }

    override suspend fun setPrivateDnsRaw(mode: String?, specifier: String?): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val targetMode = mode ?: "opportunistic"
            if (targetMode !in setOf("hostname", "opportunistic", "off")) {
                return@withContext OpResult.Failed("That DNS mode is not valid.")
            }
            if (specifier != null) {
                if (!Parsers.isValidDnsHostname(specifier)) {
                    return@withContext OpResult.Failed("That DNS hostname is not valid: $specifier")
                }
                val specResult = exec(
                    "SET_PRIVATE_DNS",
                    listOf("put", "global", "private_dns_specifier", specifier),
                )
                Parsers.writeFailureReason(specResult.stdout, specResult.stderr, specResult.exitCode, specResult.timedOut)
                    ?.let { return@withContext OpResult.Failed(it) }
            } else {
                val deleteResult = exec(
                    "SET_PRIVATE_DNS",
                    listOf("delete", "global", "private_dns_specifier"),
                )
                Parsers.writeFailureReason(deleteResult.stdout, deleteResult.stderr, deleteResult.exitCode, deleteResult.timedOut)
                    ?.let { return@withContext OpResult.Failed(it) }
            }
            val modeResult = exec(
                "SET_PRIVATE_DNS",
                listOf("put", "global", "private_dns_mode", targetMode),
            )
            Parsers.writeFailureReason(modeResult.stdout, modeResult.stderr, modeResult.exitCode, modeResult.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }

            val (actualMode, actualSpecifier) = readPrivateDnsStrict()
                ?: return@withContext OpResult.Unverified
            val modeOk = (actualMode ?: "opportunistic") == targetMode
            val specOk = (actualSpecifier == null && specifier == null) ||
                (actualSpecifier != null && specifier != null &&
                    actualSpecifier.equals(specifier, ignoreCase = true))
            if (modeOk && specOk) {
                OpResult.Success
            } else {
                OpResult.Failed(
                    "Private DNS readback mismatch: mode=$actualMode specifier=$actualSpecifier",
                )
            }
        }

    // -----------------------------------------------------------------------
    // App lifecycle (Smart Run removal + manual actions)
    // -----------------------------------------------------------------------

    override suspend fun disableApp(pkg: String): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val result = exec(
                "SET_PACKAGE_ENABLED_STATE",
                listOf("disable-user", "--user", "0", pkg),
            )
            Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }
            val disabled = readDisabledPackages(forceRefresh = true)
                ?: return@withContext OpResult.Unverified
            if (pkg in disabled) OpResult.Success
            else OpResult.Failed("$pkg is still enabled after disable")
        }

    override suspend fun enableApp(pkg: String): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val result = exec(
                "SET_PACKAGE_ENABLED_STATE",
                listOf("enable", "--user", "0", pkg),
            )
            Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }
            val disabled = readDisabledPackages(forceRefresh = true)
                ?: return@withContext OpResult.Unverified
            if (pkg !in disabled) OpResult.Success
            else OpResult.Failed("$pkg is still disabled after enable")
        }

    override suspend fun uninstallApp(pkg: String): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val result = exec(
                "UNINSTALL_PACKAGE_FOR_USER",
                listOf("uninstall", "--user", "0", pkg),
            )
            Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }
            if (!result.stdout.contains("Success")) {
                return@withContext OpResult.Failed(
                    "Uninstall of $pkg did not report Success: ${result.stdout.trim().take(120)}",
                )
            }
            val remaining = listPackage(pkg) ?: return@withContext OpResult.Unverified
            if (pkg !in remaining) OpResult.Success
            else OpResult.Failed("$pkg is still installed after uninstall")
        }

    override suspend fun installExisting(pkg: String): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val result = exec(
                "INSTALL_EXISTING_PACKAGE_FOR_USER",
                listOf("install-existing", "--user", "0", pkg),
            )
            Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }
            val present = listPackage(pkg) ?: return@withContext OpResult.Unverified
            if (pkg in present) OpResult.Success
            else OpResult.Failed("$pkg was not restored by install-existing")
        }

    override suspend fun revokePermissions(pkg: String, permissions: List<String>): OpResult =
        withContext(Dispatchers.IO) {
            if (permissions.isEmpty()) {
                return@withContext OpResult.Failed("No permissions to remove for $pkg")
            }
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val failures = mutableListOf<String>()
            for (permission in permissions) {
                val result = exec(
                    "REVOKE_RUNTIME_PERMISSION",
                    listOf("revoke", pkg, permission),
                )
                Parsers.writeFailureReason(
                    result.stdout, result.stderr, result.exitCode, result.timedOut,
                )?.let { failures += "${permission.substringAfterLast('.')}: $it" }
            }
            // Readback: every target permission must now read denied.
            // checkPermission is a local PackageManager read (no
            // shell needed) and reflects runtime-permission state.
            val stillGranted = permissions.filter { permission ->
                runCatching {
                    context.packageManager.checkPermission(permission, pkg) ==
                        PackageManager.PERMISSION_GRANTED
                }.getOrDefault(true)
            }
            when {
                stillGranted.isEmpty() -> OpResult.Success
                failures.isNotEmpty() && stillGranted.size == permissions.size ->
                    OpResult.Failed(
                        "Could not remove permissions for $pkg: ${failures.first()}",
                    )
                else -> OpResult.Failed(
                    "Still granted after removal: " +
                        stillGranted.joinToString(", ") { it.substringAfterLast('.') },
                )
            }
        }

    override suspend fun grantPermissions(pkg: String, permissions: List<String>): OpResult =
        withContext(Dispatchers.IO) {
            if (permissions.isEmpty()) {
                return@withContext OpResult.Failed("No permissions to restore for $pkg")
            }
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val failures = mutableListOf<String>()
            for (permission in permissions) {
                val result = exec(
                    "GRANT_RUNTIME_PERMISSION",
                    listOf("grant", pkg, permission),
                )
                Parsers.writeFailureReason(
                    result.stdout, result.stderr, result.exitCode, result.timedOut,
                )?.let { failures += "${permission.substringAfterLast('.')}: $it" }
            }
            // Readback: every target permission must now read granted
            // (same local PackageManager read as the revoke path).
            val stillDenied = permissions.filter { permission ->
                runCatching {
                    context.packageManager.checkPermission(permission, pkg) !=
                        PackageManager.PERMISSION_GRANTED
                }.getOrDefault(true)
            }
            when {
                stillDenied.isEmpty() -> OpResult.Success
                failures.isNotEmpty() && stillDenied.size == permissions.size ->
                    OpResult.Failed(
                        "Could not restore permissions for $pkg: ${failures.first()}",
                    )
                else -> OpResult.Failed(
                    "Still denied after restore: " +
                        stillDenied.joinToString(", ") { it.substringAfterLast('.') },
                )
            }
        }

    override suspend fun setSpecialAccess(
        pkg: String,
        permission: String,
        allowed: Boolean,
    ): OpResult = withContext(Dispatchers.IO) {
        val op = when (permission) {
            "android.permission.SYSTEM_ALERT_WINDOW" ->
                "android:system_alert_window"
            "android.permission.REQUEST_INSTALL_PACKAGES" ->
                "android:request_install_packages"
            // v2.1.4 Danger Mode: "Modify system settings" is the
            // same appop-backed special access (WRITE_SETTINGS op).
            "android.permission.WRITE_SETTINGS" ->
                "android:write_settings"
            "android.permission.PACKAGE_USAGE_STATS" ->
                "android:get_usage_stats"
            "android.permission.SCHEDULE_EXACT_ALARM" ->
                "android:schedule_exact_alarm"
            "android.permission.MANAGE_EXTERNAL_STORAGE" ->
                "android:manage_external_storage"
            else -> return@withContext OpResult.Failed(
                "Special access $permission cannot be changed automatically",
            )
        }
        setAppOpMode(pkg, op, allowed)
    }

    override suspend fun setAppOpMode(
        pkg: String,
        op: String,
        allowed: Boolean,
    ): OpResult = withContext(Dispatchers.IO) {
        if (!shizukuManager.awaitConnected()) {
            return@withContext OpResult.Failed("Shizuku is not connected")
        }
        // Same deterministic appop write + readback as the
        // battery path (package mode, uid-mode retry when a
        // stale uid mode overrides).
        val failure = setBatteryAppOp(
            pkg, op, if (allowed) AppOpMode.ALLOW else AppOpMode.IGNORE,
        )
        if (failure == null) {
            OpResult.Success
        } else {
            OpResult.Failed("Could not change $op for $pkg: $failure")
        }
    }

    // -----------------------------------------------------------------------
    // Danger Mode surfaces (v2.1.4): app links + service bindings
    // -----------------------------------------------------------------------

    override suspend fun setAppLinksAllowed(pkg: String, allowed: Boolean): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val result = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                exec(
                    "APP_LINKS",
                    listOf(
                        "set-app-links-allowed", "--user", "0",
                        "--package", pkg, allowed.toString(),
                    ),
                )
            } else {
                exec(
                    "APP_LINKS",
                    listOf(
                        "set-app-link", "--package", pkg,
                        if (allowed) "always" else "never",
                    ),
                )
            }
            Parsers.writeFailureReason(
                result.stdout, result.stderr, result.exitCode, result.timedOut,
            )?.let {
                return@withContext OpResult.Failed(
                    "Could not change Open supported links for $pkg: $it",
                )
            }
            when (val readback = readAppLinksAllowed(pkg)) {
                allowed -> OpResult.Success
                null -> OpResult.Unverified
                else -> OpResult.Failed(
                    "Open supported links for $pkg is still " +
                        "${if (readback) "on" else "off"} after change",
                )
            }
        }

    override suspend fun readAppLinksAllowed(pkg: String): Boolean? =
        withContext(Dispatchers.IO) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                runCatching {
                    val manager = context.getSystemService(
                        android.content.pm.verify.domain.DomainVerificationManager::class.java,
                    ) ?: return@runCatching null
                    // Null user state = the app declares no app
                    // links (nothing to turn off).
                    manager.getDomainVerificationUserState(pkg)?.isLinkHandlingAllowed
                }.getOrNull()
            } else {
                if (!isConnected()) return@withContext null
                val result = exec("APP_LINKS", listOf("get-app-link", pkg))
                if (result.exitCode != 0 || result.timedOut) {
                    null
                } else {
                    // Legacy (API 30) states: only an explicit
                    // "always" selection is planned off.
                    // "undefined" (no selection recorded) maps
                    // to null — the legacy shell cannot tell a
                    // domain-less app from a verified one, and
                    // planning "never" for every app would
                    // manufacture failures. Android 12+ uses
                    // the exact DomainVerificationManager path.
                    when (result.stdout.trim().lowercase()) {
                        "always" -> true
                        "never", "ask" -> false
                        else -> null
                    }
                }
            }
        }

    override suspend fun setAccessibilityEnabled(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
    ): OpResult = setSecureComponentBinding(
        pkg = pkg,
        components = components,
        enabled = enabled,
        op = "SET_ACCESSIBILITY_SERVICES",
        listKey = Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        flagKey = Settings.Secure.ACCESSIBILITY_ENABLED,
        surfaceName = "accessibility service",
    )

    override suspend fun setNotificationListenerEnabled(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
    ): OpResult = setSecureComponentBinding(
        pkg = pkg,
        components = components,
        enabled = enabled,
        op = "SET_NOTIFICATION_LISTENERS",
        listKey = "enabled_notification_listeners",
        flagKey = null,
        surfaceName = "notification access",
    )

    /**
     * Rewrites one colon-separated secure component list
     * (accessibility services / notification listeners):
     * reads the current list locally, adds or removes exactly
     * [pkg]'s [components] (other apps' bindings preserved),
     * writes via the typed settings op, then reads the
     * setting back — Success only when the readback shows
     * the components in the requested state.
     */
    private suspend fun setSecureComponentBinding(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
        op: String,
        listKey: String,
        flagKey: String?,
        surfaceName: String,
    ): OpResult = withContext(Dispatchers.IO) {
        if (!shizukuManager.awaitConnected()) {
            return@withContext OpResult.Failed("Shizuku is not connected")
        }
        val wanted = components.mapNotNull { flattenComponent(it) }.toSet()
        if (wanted.isEmpty()) {
            return@withContext OpResult.Failed(
                "No $surfaceName components known for $pkg",
            )
        }
        val current = readSecureComponents(listKey)
        val updated = if (enabled) {
            (current + wanted).sorted()
        } else {
            current.filterNot { it in wanted }
        }
        val write = exec(
            op,
            listOf("put", "secure", listKey, updated.joinToString(":")),
        )
        Parsers.writeFailureReason(
            write.stdout, write.stderr, write.exitCode, write.timedOut,
        )?.let {
            return@withContext OpResult.Failed(
                "Could not change $surfaceName for $pkg: $it",
            )
        }
        if (flagKey != null) {
            // The accessibility master flag mirrors list emptiness.
            exec(
                op,
                listOf("put", "secure", flagKey, if (updated.isEmpty()) "0" else "1"),
            )
        }
        val after = readSecureComponents(listKey)
        val present = wanted.all { it in after }
        val absent = wanted.none { it in after }
        when {
            enabled && present -> OpResult.Success
            !enabled && absent -> OpResult.Success
            else -> OpResult.Failed(
                "$surfaceName for $pkg did not read back as " +
                    if (enabled) "enabled" else "disabled",
            )
        }
    }

    private fun readSecureComponents(listKey: String): List<String> =
        runCatching {
            Settings.Secure.getString(context.contentResolver, listKey)
                ?.split(':')
                ?.mapNotNull { flattenComponent(it) }
                .orEmpty()
        }.getOrDefault(emptyList())

    /** Normalizes "pkg/.Svc" and "pkg/pkg.Svc" to one flattened form. */
    private fun flattenComponent(raw: String): String? =
        ComponentName.unflattenFromString(raw.trim())?.flattenToString()

    override suspend fun forceStop(pkg: String): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val result = exec("FORCE_STOP_PACKAGE", listOf("force-stop", pkg))
            // force-stop leaves no readable persistent state to verify against;
            // failure markers + exit code are the honest signal available.
            Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }
            OpResult.Success
        }

    // -----------------------------------------------------------------------
    // Dashboard counters (bulk query-op reads)
    // -----------------------------------------------------------------------

    override suspend fun countNotificationsOff(): Int =
        notificationsOffPackages().size

    override suspend fun countBatteryDisabled(): Int =
        batteryDisabledPackages().size

    override suspend fun notificationsOffPackages(): Set<String> =
        withContext(Dispatchers.IO) { packagesWithOpIgnore(OP_POST_NOTIFICATION) }

    override suspend fun batteryDisabledPackages(): Set<String> =
        withContext(Dispatchers.IO) { packagesWithOpIgnore(OP_RUN_ANY_IN_BACKGROUND) }

    /**
     * Packages whose [op] mode is ignore via one bulk
     * `cmd appops query-op` call. Returns empty when Shizuku is
     * disconnected or the query fails (the dashboard refresh is
     * best-effort). Output shape is version-sensitive (UNVERIFIED on
     * Vivo): package-like tokens are extracted tolerantly; the
     * dashboard intersects the result with the listable app set.
     */
    private suspend fun packagesWithOpIgnore(op: String): Set<String> {
        if (!isConnected()) return emptySet()
        val result = exec("READ_APP_OPS", listOf("appops", "query-op", op, "ignore"))
        if (result.exitCode != 0 || result.timedOut) return emptySet()
        val packageRegex = Regex("""[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+""")
        return packageRegex.findAll(result.stdout)
            .map { it.value }
            .filter { it != context.packageName }
            .toSet()
    }

    // -----------------------------------------------------------------------
    // Roles, device admin, usage-stats grant
    // -----------------------------------------------------------------------

    override suspend fun roleHolders(role: String): List<String> =
        withContext(Dispatchers.IO) {
            val shellHolders = if (isConnected()) {
                val result = exec("READ_ROLE_HOLDERS", listOf("role", "get-role-holders", role))
                if (result.exitCode == 0 && !result.timedOut) {
                    Parsers.parseRoleHolders(result.stdout)
                } else {
                    emptyList()
                }
            } else {
                emptyList()
            }
            if (shellHolders.isNotEmpty()) return@withContext shellHolders
            // Local fallback: the public RoleManager has no getRoleHolders,
            // so resolve the well-known roles through their public routes.
            localRoleHolders(role)
        }

    override suspend fun removeActiveAdmin(component: ComponentName): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val result = exec(
                "REMOVE_ACTIVE_ADMIN",
                listOf("device_policy", "remove-active-admin", component.flattenToString()),
            )
            Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }
            val stillActive = runCatching {
                context.getSystemService(DevicePolicyManager::class.java)
                    ?.activeAdmins?.contains(component) == true
            }.getOrDefault(false)
            if (stillActive) {
                OpResult.Failed("Device admin ${component.flattenToShortString()} is still active")
            } else {
                OpResult.Success
            }
        }

    override suspend fun grantUsageStatsOp(): OpResult =
        withContext(Dispatchers.IO) {
            if (!shizukuManager.awaitConnected()) {
                return@withContext OpResult.Failed("Shizuku is not connected")
            }
            val self = context.packageName
            val result = exec(
                "SET_USAGE_STATS_OP",
                listOf("appops", "set", "--user", "0", self, OP_GET_USAGE_STATS, "allow"),
            )
            Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
                ?.let { return@withContext OpResult.Failed(it) }
            val after = readAppOp(self, OP_GET_USAGE_STATS) ?: return@withContext OpResult.Unverified
            if (after == AppOpMode.ALLOW) OpResult.Success
            else OpResult.Failed("GET_USAGE_STATS is still $after after grant")
        }

    override suspend fun sharedUidSiblings(pkg: String): List<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val pm = context.packageManager
                val uid = pm.getPackageUid(pkg, 0)
                pm.getPackagesForUid(uid)?.filter { it != pkg }.orEmpty()
            }.getOrDefault(emptyList())
        }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    private fun isConnected(): Boolean = shizukuManager.status.value is ShizukuStatus.Connected

    private suspend fun exec(op: String, args: List<String>, timeoutMs: Long = 10_000L): ShellResult =
        shizukuManager.executeSpec(op, args, timeoutMs)

    /** Reads one appop; null means transport failure (state unknown), never a guessed default. */
    private suspend fun readAppOp(pkg: String, op: String): AppOpMode? {
        val result = exec("READ_APP_OPS", listOf("appops", "get", "--user", "0", pkg, op))
        if (result.exitCode != 0 || result.timedOut) return null
        return Parsers.parseAppOpMode(result.stdout, op)
    }

    /**
     * Writes a battery appop deterministically: package-mode write first
     * (what Settings does), then — only if the uid-preferred readback still
     * disagrees because a stale uid mode overrides it — a uid-mode write.
     * Returns a failure reason, or null when the readback confirms [mode].
     */
    private suspend fun setBatteryAppOp(pkg: String, op: String, mode: AppOpMode): String? {
        val token = mode.shellToken ?: return "Unsupported appop mode $mode"
        val pkgResult = exec(
            "SET_APP_OP_MODE",
            listOf("appops", "set", "--user", "0", pkg, op, token),
        )
        Parsers.writeFailureReason(pkgResult.stdout, pkgResult.stderr, pkgResult.exitCode, pkgResult.timedOut)
            ?.let { return it }
        val afterPkg = readAppOp(pkg, op) ?: return "Could not read back $op for $pkg"
        if (afterPkg == mode) return null

        // A uid mode is overriding the package mode; write the uid mode too.
        val uidResult = exec(
            "SET_APP_OP_MODE",
            listOf("appops", "set", "--uid", pkg, op, token),
        )
        Parsers.writeFailureReason(uidResult.stdout, uidResult.stderr, uidResult.exitCode, uidResult.timedOut)
            ?.let { return it }
        val afterUid = readAppOp(pkg, op) ?: return "Could not read back $op for $pkg"
        return if (afterUid == mode) null
        else "$op for $pkg is $afterUid after writing $mode"
    }

    private suspend fun setStandbyBucket(pkg: String, bucketName: String): String? {
        val result = exec(
            "SET_STANDBY_BUCKET",
            listOf("set-standby-bucket", pkg, bucketName),
        )
        return Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
    }

    private suspend fun addToWhitelist(pkg: String): String? {
        val result = exec(
            "SET_DEVICE_IDLE_WHITELIST",
            listOf("deviceidle", "whitelist", "+$pkg"),
        )
        val failure = Parsers.writeFailureReason(
            result.stdout, result.stderr, result.exitCode, result.timedOut,
        )
        invalidateWhitelistCache()
        return failure
    }

    private suspend fun removeFromWhitelist(pkg: String) {
        // ROM-fixed system entries cannot be removed; skip the doomed write.
        if (readWhitelist()?.isSystemEntry(pkg) == true) return
        exec(
            "SET_DEVICE_IDLE_WHITELIST",
            listOf("deviceidle", "whitelist", "-$pkg"),
        )
        invalidateWhitelistCache()
    }

    private fun verifyBatteryMode(pkg: String, mode: BatteryMode, raw: BatteryRawState): OpResult {
        return when (mode) {
            BatteryMode.DISABLE -> {
                val primaryOk = (raw.runAnyInBackground == AppOpMode.IGNORE ||
                    raw.runAnyInBackground == AppOpMode.DENY)
                when {
                    !primaryOk -> OpResult.Failed(
                        "Background restriction for $pkg did not stick " +
                            "(RUN_ANY_IN_BACKGROUND=${raw.runAnyInBackground})",
                    )
                    // Bucket is reinforcement: if it did not stick, say so
                    // honestly instead of claiming full success.
                    raw.standbyBucket != BUCKET_RESTRICTED -> OpResult.Unverified
                    else -> OpResult.Success
                }
            }
            BatteryMode.SMART -> {
                val opsDefault = raw.runAnyInBackground == AppOpMode.DEFAULT &&
                    raw.runInBackground == AppOpMode.DEFAULT
                when {
                    !opsDefault -> OpResult.Failed(
                        "Smart mode for $pkg did not stick " +
                            "(RUN_ANY=${raw.runAnyInBackground}, RUN_IN=${raw.runInBackground})",
                    )
                    raw.whitelisted && !raw.whitelistedBySystem -> OpResult.Failed(
                        "$pkg is still battery-whitelisted after Smart mode",
                    )
                    else -> OpResult.Success
                }
            }
            BatteryMode.ALWAYS_ALLOW -> {
                // The whitelist is the durable lever; it exempts the app from
                // bucket restrictions, so a drifting bucket does not fail this.
                if (raw.whitelisted && raw.runAnyInBackground == AppOpMode.ALLOW) {
                    OpResult.Success
                } else {
                    OpResult.Failed(
                        "Always Allow for $pkg did not stick " +
                            "(whitelisted=${raw.whitelisted}, RUN_ANY=${raw.runAnyInBackground})",
                    )
                }
            }
        }
    }

    private sealed interface GrantedRead {
        data class Known(val granted: Boolean?) : GrantedRead
        data object TransportFailed : GrantedRead
    }

    private suspend fun readPostNotificationsGranted(pkg: String): GrantedRead {
        val now = System.currentTimeMillis()
        postNotifGrantedCache[pkg]?.takeIf { it.fresh(now) }?.let {
            return GrantedRead.Known(it.value)
        }
        val result = exec("DUMP_SYS_SERVICE", listOf("package", pkg), timeoutMs = 30_000L)
        if (result.exitCode != 0 || result.timedOut) return GrantedRead.TransportFailed
        val granted = Parsers.parsePostNotificationsGranted(result.stdout)
        postNotifGrantedCache[pkg] = Cached(granted, now)
        return GrantedRead.Known(granted)
    }

    private fun invalidatePostNotifCache(pkg: String) {
        postNotifGrantedCache.remove(pkg)
    }

    private suspend fun readNetPolicySnapshot(forceRefresh: Boolean = false): NetPolicySnapshot? {
        val now = System.currentTimeMillis()
        if (!forceRefresh) {
            netPolicyCache?.takeIf { it.fresh(now) }?.let { return it.value }
        }
        val blacklistResult = exec(
            "READ_NET_POLICY",
            listOf("netpolicy", "list", "restrict-background-blacklist"),
        )
        if (blacklistResult.exitCode != 0 || blacklistResult.timedOut) return null
        val whitelistResult = exec(
            "READ_NET_POLICY",
            listOf("netpolicy", "list", "restrict-background-whitelist"),
        )
        if (whitelistResult.exitCode != 0 || whitelistResult.timedOut) return null
        val saverResult = exec(
            "READ_NET_POLICY",
            listOf("netpolicy", "get", "restrict-background"),
        )
        val snapshot = NetPolicySnapshot(
            blacklist = Parsers.parseNetPolicyUidList(blacklistResult.stdout),
            whitelist = Parsers.parseNetPolicyUidList(whitelistResult.stdout),
            dataSaverEnabled = if (saverResult.exitCode == 0 && !saverResult.timedOut) {
                Parsers.parseDataSaverEnabled(saverResult.stdout)
            } else {
                null
            },
        )
        cacheMutex.withLock { netPolicyCache = Cached(snapshot, now) }
        return snapshot
    }

    private suspend fun readWhitelist(forceRefresh: Boolean = false): Parsers.WhitelistParse? {
        val now = System.currentTimeMillis()
        if (!forceRefresh) {
            whitelistCache?.takeIf { it.fresh(now) }?.let { return it.value }
        }
        val result = exec("READ_DEVICE_IDLE_WHITELIST", listOf("deviceidle", "whitelist"))
        if (result.exitCode != 0 || result.timedOut) return null
        val parsed = Parsers.parseWhitelist(result.stdout)
        cacheMutex.withLock { whitelistCache = Cached(parsed, now) }
        return parsed
    }

    private suspend fun invalidateWhitelistCache() {
        cacheMutex.withLock { whitelistCache = null }
    }

    private suspend fun readDisabledPackages(forceRefresh: Boolean = false): Set<String>? {
        val now = System.currentTimeMillis()
        if (!forceRefresh) {
            disabledCache?.takeIf { it.fresh(now) }?.let { return it.value }
        }
        val result = exec("READ_PACKAGE_LIST", listOf("list", "packages", "-d"))
        if (result.exitCode != 0 || result.timedOut) return null
        val parsed = Parsers.parsePackageList(result.stdout)
        cacheMutex.withLock { disabledCache = Cached(parsed, now) }
        return parsed
    }

    private suspend fun listPackage(pkg: String): Set<String>? {
        val result = exec("READ_PACKAGE_LIST", listOf("list", "packages", pkg))
        if (result.exitCode != 0 || result.timedOut) return null
        return Parsers.parsePackageList(result.stdout)
    }

    private fun isIgnoringBatteryOptimizations(pkg: String): Boolean? =
        runCatching {
            context.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(pkg)
        }.getOrNull()

    private fun isPersistent(pkg: String): Boolean =
        runCatching {
            val info = context.packageManager.getApplicationInfo(pkg, 0)
            (info.flags and ApplicationInfo.FLAG_PERSISTENT) != 0
        }.getOrDefault(false)

    private fun isDeviceOrProfileOwner(pkg: String): Boolean =
        runCatching {
            val dpm = context.getSystemService(DevicePolicyManager::class.java)
            dpm?.isDeviceOwnerApp(pkg) == true || dpm?.isProfileOwnerApp(pkg) == true
        }.getOrDefault(false)

    /** Current home/dialer/SMS/IME holders, resolved locally (no shell needed). */
    private fun runtimeRoleHolders(): Set<String> {
        val holders = mutableSetOf<String>()
        holders += localRoleHolders(RoleManager.ROLE_HOME)
        holders += localRoleHolders(RoleManager.ROLE_DIALER)
        holders += localRoleHolders(RoleManager.ROLE_SMS)
        runCatching {
            val ime = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.DEFAULT_INPUT_METHOD,
            )
            ime?.substringBefore('/')?.takeIf { it.isNotEmpty() }?.let(holders::add)
        }
        return holders
    }

    /**
     * Resolves holders of a well-known role through public APIs
     * (RoleManager.getRoleHolders is not public). Unknown roles yield an
     * empty list; the shell `cmd role get-role-holders` path covers those.
     */
    private fun localRoleHolders(role: String): List<String> {
        val pm = context.packageManager
        return runCatching {
            when (role) {
                RoleManager.ROLE_HOME -> {
                    val intent = android.content.Intent(android.content.Intent.ACTION_MAIN)
                        .addCategory(android.content.Intent.CATEGORY_HOME)
                    listOfNotNull(
                        pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
                            ?.activityInfo?.packageName,
                    )
                }
                RoleManager.ROLE_DIALER -> listOfNotNull(
                    context.getSystemService(android.telecom.TelecomManager::class.java)
                        ?.defaultDialerPackage,
                )
                RoleManager.ROLE_SMS -> listOfNotNull(
                    android.provider.Telephony.Sms.getDefaultSmsPackage(context),
                )
                RoleManager.ROLE_BROWSER -> {
                    val intent = android.content.Intent(
                        android.content.Intent.ACTION_VIEW,
                        android.net.Uri.parse("https://example.com"),
                    )
                    listOfNotNull(
                        pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
                            ?.activityInfo?.packageName,
                    )
                }
                else -> emptyList()
            }
        }.getOrDefault(emptyList())
    }

    private suspend fun writePrivateDnsMode(mode: String, expectedSpecifier: String?): OpResult {
        val result = exec(
            "SET_PRIVATE_DNS",
            listOf("put", "global", "private_dns_mode", mode),
        )
        Parsers.writeFailureReason(result.stdout, result.stderr, result.exitCode, result.timedOut)
            ?.let { return OpResult.Failed(it) }
        val (actualMode, actualSpecifier) = readPrivateDnsStrict() ?: return OpResult.Unverified
        val modeOk = (actualMode ?: "opportunistic") == mode
        val specOk = expectedSpecifier == null ||
            (actualSpecifier != null && actualSpecifier.equals(expectedSpecifier, ignoreCase = true))
        return if (modeOk && specOk) {
            OpResult.Success
        } else {
            OpResult.Failed(
                "Private DNS readback mismatch: mode=$actualMode specifier=$actualSpecifier",
            )
        }
    }

    private fun parseSettingsValue(stdout: String): String? {
        val value = stdout.trim()
        return if (value.isEmpty() || value.equals("null", ignoreCase = true)) null else value
    }

    private fun isTolerablePermissionFailure(reason: String): Boolean {
        val lower = reason.lowercase()
        return "unknown permission" in lower ||
            "not a changeable permission" in lower ||
            "not requested" in lower ||
            "does not request" in lower
    }

    companion object {
        private const val TAG = "ShizukuGateway"
        private const val CACHE_TTL_MS = 60_000L
        private const val CAPABILITY_TTL_MS = 7L * 24 * 60 * 60 * 1000

        private const val OP_POST_NOTIFICATION = "POST_NOTIFICATION"
        private const val OP_RUN_ANY_IN_BACKGROUND = "RUN_ANY_IN_BACKGROUND"
        private const val OP_RUN_IN_BACKGROUND = "RUN_IN_BACKGROUND"
        private const val OP_GET_USAGE_STATS = "GET_USAGE_STATS"
        private const val POST_NOTIFICATIONS_PERMISSION = "android.permission.POST_NOTIFICATIONS"

        private const val BUCKET_EXEMPTED = 5
        private const val BUCKET_RESTRICTED = 45

        /** Hardcoded battery-control exclusions (feasibility §4). */
        private val HARDCODED_EXCLUSIONS = setOf(
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.android.phone",
            "com.android.server.telecom",
            "com.android.shell",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.providers.settings",
            "com.android.providers.telephony",
            "com.android.bluetooth",
            "com.google.android.gms",
            "moe.shizuku.privileged.api",
        )
    }
}
