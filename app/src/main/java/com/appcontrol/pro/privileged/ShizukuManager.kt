package com.appcontrol.pro.privileged

import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.Uri
import android.os.DeadObjectException
import android.os.IBinder
import android.os.RemoteException
import com.appcontrol.pro.BuildConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import rikka.shizuku.Shizuku

sealed interface ShizukuStatus {
    data object NotInstalled : ShizukuStatus
    data object NotRunning : ShizukuStatus
    data class PermissionRequired(val apiVersion: Int) : ShizukuStatus

    /**
     * A connection episode in progress (v2.1.4 Worker L):
     * [stage] is the real connection stage reached, [percent]
     * its milestone (monotonic within the episode, never 100 —
     * 100 is reserved for [Connected]), [attempt] the 1-based
     * bind try. The UI creeps from [percent] toward the stage
     * cap (see [ConnectProgress]) without ever claiming 100.
     */
    data class Connecting(
        val apiVersion: Int,
        val stage: ConnectStage = ConnectStage.BINDING,
        val percent: Int = 70,
        val attempt: Int = 1,
    ) : ShizukuStatus

    data class Connected(val uid: Int, val apiVersion: Int, val isAdbMode: Boolean) : ShizukuStatus
    data class Error(val message: String) : ShizukuStatus
}

/**
 * Flap-damping decision (v2.1.4): only a downgrade FROM Connected
 * is held for the grace window; every other transition (upgrades,
 * lateral moves between non-connected states) emits immediately.
 * The hold itself lives in [ShizukuConnectionMachine] (reconnectable
 * losses only; the Shizuku server binder's death settles at once).
 */
object ShizukuFlapDamping {
    fun isDowngrade(current: ShizukuStatus, next: ShizukuStatus): Boolean =
        current is ShizukuStatus.Connected && next !is ShizukuStatus.Connected
}

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean,
) {
    val isSuccess: Boolean get() = exitCode == 0 && !timedOut
}

/**
 * The one managed Shizuku connection (v2.1.4 Worker L).
 *
 * All connection decisions live in [ShizukuConnectionMachine];
 * this adapter only feeds it events (Shizuku binder callbacks,
 * probe results, timers, op deaths) and executes its effects
 * (probe, single-flight bind, timer scheduling). Screens and
 * ViewModels consume [status] — they never bind, ping, or
 * re-derive connection state themselves.
 *
 * Stability contract (Jit's 8 Dec 2026 phone finding — banner
 * and row states flapping while Shizuku was connected):
 *  - refreshStatus() while Connected or Connecting is a no-op:
 *    no IPC, no emission, no rebind.
 *  - A single failed op never tears the connection down; only a
 *    genuinely dead binder (DeadObjectException, dead binder
 *    liveness, death recipient, service disconnect) starts a
 *    reconnect, single-flight with capped exponential backoff.
 *  - A reconnect inside [FLAP_GRACE_MS] is invisible to the UI:
 *    the published state never leaves Connected.
 */
class ShizukuManager(private val context: Context) {

    private val _status = MutableStateFlow<ShizukuStatus>(ShizukuStatus.NotRunning)
    val status: StateFlow<ShizukuStatus> = _status.asStateFlow()

    private val _serviceBound = MutableStateFlow(false)

    /**
     * True only while the UserService binder is actually bound
     * and the connection machine is in its Connected phase.
     * Unlike [status] — whose Connected value is intentionally
     * held through the flap-grace window so the UI never
     * flickers — this seam drops the moment the service is
     * lost. Safety gates that must never start work on a
     * rebounding connection (Danger Mode) consume this, not
     * the published UI status.
     */
    val serviceBound: StateFlow<Boolean> = _serviceBound.asStateFlow()

    /** Synchronous form of [serviceBound] for poll-style gates. */
    fun isServiceBound(): Boolean = synchronized(lock) {
        machine.isConnected && serviceFlow.value != null
    }

    private val machine = ShizukuConnectionMachine()
    private val lock = Any()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val timerJobs = mutableMapOf<TimerToken, Job>()

    /** Bound UserService (null unless truly connected). */
    private val serviceFlow = MutableStateFlow<IPrivilegedOps?>(null)

    @Volatile
    private var serviceBinder: IBinder? = null
    private var listenersRegistered = false

    private val userServiceArgs by lazy {
        Shizuku.UserServiceArgs(ComponentName(context, PrivilegedOpsService::class.java))
            .daemon(false)
            .processNameSuffix("privileged_ops")
            .debuggable(BuildConfig.DEBUG)
            .version(BuildConfig.VERSION_CODE)
    }

    private val deathRecipient = IBinder.DeathRecipient {
        clearService()
        dispatch(ShizukuEvent.ServiceBinderDied)
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val bound = IPrivilegedOps.Stub.asInterface(service)
            val uid = runCatching { bound.uid }.getOrDefault(-1)
            if (bound == null || uid < 0) {
                clearService()
                dispatch(ShizukuEvent.BindFailed("UserService uid unreadable"))
                return
            }
            serviceBinder = service
            runCatching { service?.linkToDeath(deathRecipient, 0) }
            serviceFlow.value = bound
            val apiVer = runCatching { Shizuku.getVersion() }.getOrDefault(-1)
            dispatch(ShizukuEvent.ServiceConnected(uid, apiVer))
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            clearService()
            dispatch(ShizukuEvent.ServiceDisconnected)
        }
    }

    private val binderReceivedListener = Shizuku.OnBinderReceivedListener {
        dispatch(ShizukuEvent.BinderReceived)
    }

    private val binderDeadListener = Shizuku.OnBinderDeadListener {
        clearService()
        dispatch(ShizukuEvent.BinderDead)
    }

    private val permissionListener = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
        if (requestCode == REQUEST_CODE_SHIZUKU) {
            val apiVer = runCatching { Shizuku.getVersion() }.getOrDefault(-1)
            dispatch(
                ShizukuEvent.PermissionResult(
                    granted = grantResult == PackageManager.PERMISSION_GRANTED,
                    apiVersion = apiVer,
                ),
            )
        }
    }

    fun register() {
        if (listenersRegistered) return
        listenersRegistered = true
        Shizuku.addBinderReceivedListenerSticky(binderReceivedListener)
        Shizuku.addBinderDeadListener(binderDeadListener)
        Shizuku.addRequestPermissionResultListener(permissionListener)
        dispatch(ShizukuEvent.RefreshRequested)
    }

    fun unregister() {
        if (!listenersRegistered) return
        listenersRegistered = false
        dispatch(ShizukuEvent.Unregistered)
        Shizuku.removeBinderReceivedListener(binderReceivedListener)
        Shizuku.removeBinderDeadListener(binderDeadListener)
        Shizuku.removeRequestPermissionResultListener(permissionListener)
        runCatching { Shizuku.unbindUserService(userServiceArgs, serviceConnection, true) }
        clearService()
    }

    /**
     * Re-evaluate the connection (ON_RESUME, manual retry).
     * While Connected or Connecting this is a no-op by design —
     * the machine owns the outcome and no IPC is spent.
     */
    fun refreshStatus() {
        dispatch(ShizukuEvent.RefreshRequested)
    }

    fun requestPermission() {
        if (runCatching { Shizuku.pingBinder() }.getOrDefault(false)) {
            runCatching { Shizuku.requestPermission(REQUEST_CODE_SHIZUKU) }
        } else {
            dispatch(ShizukuEvent.RefreshRequested)
        }
    }

    /**
     * Waits (up to [timeoutMs]) for the UserService to be bound,
     * joining the single in-flight attempt instead of starting
     * another. Returns at once when already connected.
     */
    suspend fun awaitConnected(timeoutMs: Long = 5_000L): Boolean {
        if (serviceFlow.value != null) return true
        dispatch(ShizukuEvent.RefreshRequested)
        return withTimeoutOrNull(timeoutMs) {
            serviceFlow.first { it != null }
        } != null
    }

    /**
     * Executes one typed op. Only a genuinely dead binder starts
     * a reconnect (single-flight, backoff); the op then retries
     * exactly once on the rebound service. Any other failure
     * fails this op only — the connection and every other
     * in-flight caller are untouched (v2.1.4: previously ANY
     * throwable nulled the shared service, so one transient
     * failure under parallel load cascaded into a full
     * disconnect/reload flap across every screen).
     */
    suspend fun executeSpec(opCode: String, args: List<String>, timeoutMs: Long): ShellResult =
        withContext(Dispatchers.IO) {
            val service = serviceFlow.value ?: run {
                if (!awaitConnected()) {
                    return@withContext ShellResult(
                        -1, "", "Shizuku service not connected (read-only mode)", false,
                    )
                }
                serviceFlow.value ?: return@withContext ShellResult(
                    -1, "", "Shizuku service not connected (read-only mode)", false,
                )
            }
            try {
                executeOnce(service, opCode, args, timeoutMs)
            } catch (first: Throwable) {
                if (!isBinderDeath(first)) {
                    return@withContext ShellResult(
                        -1, "", first.message ?: "Binder call failed", false,
                    )
                }
                onOpBinderDied(service)
                if (!awaitConnected()) {
                    return@withContext ShellResult(
                        -1, "", first.message ?: "Binder call failed", false,
                    )
                }
                val rebound = serviceFlow.value ?: return@withContext ShellResult(
                    -1, "", first.message ?: "Binder call failed", false,
                )
                try {
                    executeOnce(rebound, opCode, args, timeoutMs)
                } catch (second: Throwable) {
                    if (isBinderDeath(second)) onOpBinderDied(rebound)
                    ShellResult(-1, "", second.message ?: "Binder call failed", false)
                }
            }
        }

    /** True only when the binder is genuinely dead, not merely busy. */
    private fun isBinderDeath(error: Throwable): Boolean = when (error) {
        is DeadObjectException -> true
        // A null binder here means the death recipient already
        // cleared the service mid-call — that is a death too,
        // and the op deserves its one rebound retry.
        is RemoteException -> serviceBinder?.isBinderAlive != true
        else -> false
    }

    private fun onOpBinderDied(failedService: IPrivilegedOps) {
        // Clear only the service instance that died; a newer
        // rebound service must never be nulled by a stale caller.
        if (serviceFlow.value === failedService) clearService()
        dispatch(ShizukuEvent.OpBinderDied)
    }

    private fun clearService() {
        runCatching { serviceBinder?.unlinkToDeath(deathRecipient, 0) }
        serviceBinder = null
        serviceFlow.value = null
    }

    // -----------------------------------------------------------------
    // Machine plumbing
    // -----------------------------------------------------------------

    private fun dispatch(event: ShizukuEvent) {
        val effects: List<ShizukuEffect>
        synchronized(lock) {
            effects = machine.onEvent(event, System.currentTimeMillis())
            publishLocked()
        }
        effects.forEach(::executeEffect)
    }

    private fun publishLocked() {
        _status.value = machine.published(System.currentTimeMillis())
        _serviceBound.value = machine.isConnected && serviceFlow.value != null
    }

    private fun executeEffect(effect: ShizukuEffect) {
        when (effect) {
            ShizukuEffect.Probe -> dispatch(ShizukuEvent.ProbeResult(probe()))
            ShizukuEffect.BindService -> bindService()
            is ShizukuEffect.ScheduleTimer -> scheduleTimer(effect.token, effect.delayMs)
            is ShizukuEffect.CancelTimer -> cancelTimer(effect.token)
        }
    }

    private fun probe(): ShizukuProbe {
        if (!isShizukuInstalled()) {
            return ShizukuProbe(
                installed = false, binderAlive = false,
                apiVersion = -1, permissionGranted = false,
            )
        }
        val alive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
        if (!alive) {
            return ShizukuProbe(
                installed = true, binderAlive = false,
                apiVersion = -1, permissionGranted = false,
            )
        }
        val apiVer = runCatching { Shizuku.getVersion() }.getOrDefault(-1)
        val granted = runCatching {
            Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)
        return ShizukuProbe(
            installed = true, binderAlive = true,
            apiVersion = apiVer, permissionGranted = granted,
        )
    }

    private fun bindService() {
        runCatching { Shizuku.bindUserService(userServiceArgs, serviceConnection) }
            .onFailure { err ->
                android.util.Log.w("ShizukuManager", "UserService bind failed", err)
                dispatch(ShizukuEvent.BindFailed(err.message ?: "bind failed"))
            }
    }

    private fun scheduleTimer(token: TimerToken, delayMs: Long) {
        cancelTimer(token)
        val job = scope.launch {
            delay(delayMs)
            dispatch(ShizukuEvent.TimerFired(token))
        }
        synchronized(lock) { timerJobs[token] = job }
    }

    private fun cancelTimer(token: TimerToken) {
        synchronized(lock) { timerJobs.remove(token) }?.cancel()
    }

    private fun executeOnce(
        service: IPrivilegedOps,
        opCode: String,
        args: List<String>,
        timeoutMs: Long,
    ): ShellResult {
        val raw = service.executeTypedOp(opCode, args.toTypedArray(), timeoutMs)
        val obj = JSONObject(raw)
        return ShellResult(
            exitCode = obj.optInt("exit_code", -1),
            stdout = obj.optString("stdout", ""),
            stderr = obj.optString("stderr", ""),
            timedOut = obj.optBoolean("timed_out", false),
        )
    }

    suspend fun executeSpecJson(spec: JSONObject): ShellResult {
        val op = spec.getString("op")
        val argsArr: JSONArray = spec.getJSONArray("args")
        val args = List(argsArr.length()) { idx -> argsArr.getString(idx) }
        val timeout = spec.optLong("timeout_ms", 10_000L)
        return executeSpec(op, args, timeout)
    }

    private fun isShizukuInstalled(): Boolean {
        return runCatching {
            context.packageManager.getPackageInfo(ShizukuLauncher.SHIZUKU_PACKAGE, 0)
            true
        }.getOrDefault(false)
    }

    companion object {
        const val REQUEST_CODE_SHIZUKU = 4101

        /** Downgrade hold window for flap damping (v2.1.4). */
        const val FLAP_GRACE_MS: Long = 900L
    }
}

object ShizukuLauncher {
    const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
    const val PLAY_STORE_MARKET_URI = "market://details?id=$SHIZUKU_PACKAGE"
    const val PLAY_STORE_HTTPS_URI = "https://play.google.com/store/apps/details?id=$SHIZUKU_PACKAGE"

    fun openPlayStore(context: Context): Boolean {
        val marketIntent = Intent(Intent.ACTION_VIEW, Uri.parse(PLAY_STORE_MARKET_URI)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            context.startActivity(marketIntent)
            return true
        } catch (_: ActivityNotFoundException) {
            // Fall through to HTTPS Play Store URL
        } catch (_: Throwable) {
            // Fall through to HTTPS Play Store URL
        }
        val webIntent = Intent(Intent.ACTION_VIEW, Uri.parse(PLAY_STORE_HTTPS_URI)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(webIntent)
            true
        }.getOrDefault(false)
    }

    fun openShizukuApp(context: Context): Boolean {
        val launchIntent = context.packageManager.getLaunchIntentForPackage(SHIZUKU_PACKAGE) ?: return false
        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return runCatching {
            context.startActivity(launchIntent)
            true
        }.getOrDefault(false)
    }
}
