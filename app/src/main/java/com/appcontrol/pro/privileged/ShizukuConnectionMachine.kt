package com.appcontrol.pro.privileged

/**
 * Shizuku connection state machine (v2.1.4 Worker L).
 *
 * One managed connection, one source of truth. This pure machine
 * owns every connection decision; [ShizukuManager] is a thin
 * Android adapter that feeds it events (binder callbacks, probe
 * results, timers) and executes its effects (probe, bind,
 * schedule a timer). No Android or Shizuku statics live here, so
 * the stability contract is unit-testable without a device:
 *
 *  - Single flight: at most one bind attempt is ever in flight;
 *    refresh storms while Connected or Connecting are no-ops
 *    (zero IPC, zero emissions).
 *  - Reconnect only on genuine loss, with capped exponential
 *    backoff (500 ms → 8 s, at most [MAX_BIND_TRIES] tries per
 *    episode), then one settled Error — never a bind loop.
 *  - Flap hysteresis: a reconnectable loss from Connected holds
 *    the published Connected state for [ShizukuManager.FLAP_GRACE_MS];
 *    a rebind inside the window is invisible to the UI. Only the
 *    Shizuku server binder's death publishes NotRunning at once
 *    (a definitive loss; the server's return re-enters through
 *    BinderReceived).
 *  - Honest progress: Connecting carries a real stage
 *    (binder → permission → service binding) and a milestone
 *    percent that never regresses inside an episode and never
 *    reaches 100 before the service is truly bound.
 */
enum class ConnectStage {
    /** Shizuku binder received; version/permission probe running. */
    BINDER,

    /** Binder alive; permission verified, bind about to start. */
    PERMISSION,

    /** bindUserService issued; awaiting the service binder. */
    BINDING,
}

/** Milestone percents + creep caps per stage (never 100 early). */
object ConnectProgress {
    fun milestone(stage: ConnectStage): Int = when (stage) {
        ConnectStage.BINDER -> 20
        ConnectStage.PERMISSION -> 45
        ConnectStage.BINDING -> 70
    }

    /** UI creep target while waiting at [stage] (always < 100). */
    fun cap(stage: ConnectStage): Int = when (stage) {
        ConnectStage.BINDER -> 40
        ConnectStage.PERMISSION -> 65
        ConnectStage.BINDING -> 90
    }

    const val CONNECTED_PERCENT: Int = 100
}

/** Facts gathered by one adapter probe (installed/alive/version/grant). */
data class ShizukuProbe(
    val installed: Boolean,
    val binderAlive: Boolean,
    val apiVersion: Int,
    val permissionGranted: Boolean,
)

sealed interface ShizukuEvent {
    /** ON_RESUME / manual retry / awaitConnected kick. */
    data object RefreshRequested : ShizukuEvent

    /** Shizuku server binder arrived (sticky listener). */
    data object BinderReceived : ShizukuEvent

    /** Shizuku server binder died (definitive loss). */
    data object BinderDead : ShizukuEvent

    /** Adapter probe finished. */
    data class ProbeResult(val probe: ShizukuProbe) : ShizukuEvent

    /** UserService bound and answering. */
    data class ServiceConnected(val uid: Int, val apiVersion: Int) : ShizukuEvent

    /** UserService disconnected (reconnectable loss). */
    data object ServiceDisconnected : ShizukuEvent

    /** UserService binder death recipient fired (reconnectable loss). */
    data object ServiceBinderDied : ShizukuEvent

    /** bindUserService threw synchronously. */
    data class BindFailed(val message: String) : ShizukuEvent

    /** A privileged op found the binder dead mid-call. */
    data object OpBinderDied : ShizukuEvent

    /** Shizuku permission dialog answered. */
    data class PermissionResult(val granted: Boolean, val apiVersion: Int) : ShizukuEvent

    /** A scheduled timer fired; stale tokens are ignored. */
    data class TimerFired(val token: TimerToken) : ShizukuEvent

    /** Manager unregistered (listeners removed). */
    data object Unregistered : ShizukuEvent
}

enum class TimerToken { GRACE_EXPIRY, RETRY }

sealed interface ShizukuEffect {
    /** Run one installed/alive/version/permission probe. */
    data object Probe : ShizukuEffect

    /** Issue the single bindUserService call for this attempt. */
    data object BindService : ShizukuEffect

    /** Schedule [token] to fire after [delayMs] (replaces any pending). */
    data class ScheduleTimer(val token: TimerToken, val delayMs: Long) : ShizukuEffect

    /** Cancel a pending [token] timer. */
    data class CancelTimer(val token: TimerToken) : ShizukuEffect
}

class ShizukuConnectionMachine {

    private sealed interface Phase {
        /** Settled non-connected state (published as-is). */
        data class Settled(val status: ShizukuStatus) : Phase

        data class Connecting(
            val apiVersion: Int,
            val stage: ConnectStage,
            /** 1-based bind try within this episode. */
            val attempt: Int,
            /** Highest milestone reached this episode (never regresses). */
            val peakPercent: Int,
            /** True when this episode began as a loss from Connected. */
            val fromConnected: Boolean,
            /** Held Connected value while [graceDeadlineMs] is ahead. */
            val heldConnected: ShizukuStatus.Connected?,
            val graceDeadlineMs: Long,
            /** A bind is in flight (vs waiting for the retry timer). */
            val bindInFlight: Boolean,
        ) : Phase

        data class Connected(val status: ShizukuStatus.Connected) : Phase
    }

    private var phase: Phase = Phase.Settled(ShizukuStatus.NotRunning)

    /** True while a probe effect is outstanding (single-flight probes). */
    private var probeInFlight: Boolean = false

    /** The status the UI should render at [nowMs]. */
    fun published(nowMs: Long): ShizukuStatus = when (val p = phase) {
        is Phase.Settled -> p.status
        is Phase.Connected -> p.status
        is Phase.Connecting -> {
            val held = p.heldConnected
            if (held != null && nowMs < p.graceDeadlineMs) {
                held
            } else {
                ShizukuStatus.Connecting(
                    apiVersion = p.apiVersion,
                    stage = p.stage,
                    percent = p.peakPercent,
                    attempt = p.attempt,
                )
            }
        }
    }

    /** True when the UserService is bound and usable right now. */
    val isConnected: Boolean get() = phase is Phase.Connected

    fun onEvent(event: ShizukuEvent, nowMs: Long): List<ShizukuEffect> {
        return when (event) {
            ShizukuEvent.Unregistered -> {
                probeInFlight = false
                phase = Phase.Settled(ShizukuStatus.NotRunning)
                listOf(
                    ShizukuEffect.CancelTimer(TimerToken.GRACE_EXPIRY),
                    ShizukuEffect.CancelTimer(TimerToken.RETRY),
                )
            }
            ShizukuEvent.BinderDead -> onServerBinderDead()
            ShizukuEvent.RefreshRequested -> onRefresh()
            ShizukuEvent.BinderReceived -> onBinderReceived(nowMs)
            is ShizukuEvent.ProbeResult -> onProbeResult(event.probe, nowMs)
            is ShizukuEvent.ServiceConnected -> onServiceConnected(event)
            ShizukuEvent.ServiceDisconnected,
            ShizukuEvent.ServiceBinderDied,
            ShizukuEvent.OpBinderDied -> onServiceLoss(nowMs)
            is ShizukuEvent.BindFailed -> onBindFailed(nowMs)
            is ShizukuEvent.PermissionResult -> onPermissionResult(event)
            is ShizukuEvent.TimerFired -> onTimer(event.token, nowMs)
        }
    }

    private fun onServerBinderDead(): List<ShizukuEffect> {
        probeInFlight = false
        phase = Phase.Settled(ShizukuStatus.NotRunning)
        return listOf(
            ShizukuEffect.CancelTimer(TimerToken.GRACE_EXPIRY),
            ShizukuEffect.CancelTimer(TimerToken.RETRY),
        )
    }

    private fun onRefresh(): List<ShizukuEffect> = when (phase) {
        // Connected: refresh is a no-op — no IPC, no emission.
        // Connecting: the single attempt already owns the outcome.
        is Phase.Connected, is Phase.Connecting -> emptyList()
        is Phase.Settled -> probeOnce()
    }

    private fun onBinderReceived(nowMs: Long): List<ShizukuEffect> = when (val p = phase) {
        is Phase.Connected -> emptyList()
        is Phase.Connecting -> {
            // Binder (re)arrived mid-episode: probe now instead of
            // waiting out a retry backoff.
            if (p.bindInFlight) emptyList() else probeOnce()
        }
        is Phase.Settled -> {
            // The binder's arrival is real progress: publish the
            // BINDER stage at once, then probe version/permission.
            phase = Phase.Connecting(
                apiVersion = -1,
                stage = ConnectStage.BINDER,
                attempt = 1,
                peakPercent = ConnectProgress.milestone(ConnectStage.BINDER),
                fromConnected = false,
                heldConnected = null,
                graceDeadlineMs = nowMs,
                bindInFlight = false,
            )
            probeOnce()
        }
    }

    private fun onProbeResult(probe: ShizukuProbe, nowMs: Long): List<ShizukuEffect> {
        probeInFlight = false
        if (phase is Phase.Connected) return emptyList()
        if (!probe.installed) return settle(ShizukuStatus.NotInstalled)
        if (!probe.binderAlive) return settle(ShizukuStatus.NotRunning)
        if (probe.apiVersion < MIN_API_VERSION) {
            return settle(ShizukuStatus.Error(TOO_OLD_MESSAGE))
        }
        if (!probe.permissionGranted) {
            return settle(ShizukuStatus.PermissionRequired(probe.apiVersion))
        }
        // Binder alive + permission granted: bind (single flight).
        val current = phase as? Phase.Connecting
        if (current != null && current.bindInFlight) return emptyList()
        val attempt = current?.attempt ?: 1
        val peak = maxOf(
            current?.peakPercent ?: 0,
            ConnectProgress.milestone(ConnectStage.BINDING),
        )
        phase = Phase.Connecting(
            apiVersion = probe.apiVersion,
            stage = ConnectStage.BINDING,
            attempt = attempt,
            peakPercent = peak,
            fromConnected = current?.fromConnected ?: false,
            heldConnected = current?.heldConnected,
            graceDeadlineMs = current?.graceDeadlineMs ?: nowMs,
            bindInFlight = true,
        )
        return listOf(ShizukuEffect.BindService)
    }

    private fun onServiceConnected(event: ShizukuEvent.ServiceConnected): List<ShizukuEffect> {
        probeInFlight = false
        phase = Phase.Connected(
            ShizukuStatus.Connected(
                uid = event.uid,
                apiVersion = event.apiVersion,
                isAdbMode = event.uid == ADB_UID,
            ),
        )
        return listOf(
            ShizukuEffect.CancelTimer(TimerToken.GRACE_EXPIRY),
            ShizukuEffect.CancelTimer(TimerToken.RETRY),
        )
    }

    /** Reconnectable loss: service disconnected / binder died / op death. */
    private fun onServiceLoss(nowMs: Long): List<ShizukuEffect> = when (val p = phase) {
        is Phase.Connected -> {
            phase = Phase.Connecting(
                apiVersion = p.status.apiVersion,
                stage = ConnectStage.BINDING,
                attempt = 1,
                peakPercent = ConnectProgress.milestone(ConnectStage.BINDING),
                fromConnected = true,
                heldConnected = p.status,
                graceDeadlineMs = nowMs + ShizukuManager.FLAP_GRACE_MS,
                bindInFlight = false,
            )
            listOf(
                ShizukuEffect.ScheduleTimer(
                    TimerToken.GRACE_EXPIRY, ShizukuManager.FLAP_GRACE_MS,
                ),
                ShizukuEffect.ScheduleTimer(TimerToken.RETRY, backoffMs(1)),
            )
        }
        is Phase.Connecting -> {
            // Loss during an attempt (e.g. disconnect right after
            // bind): counts as a failed try.
            if (p.bindInFlight) onAttemptFailed(p, nowMs) else emptyList()
        }
        is Phase.Settled -> emptyList()
    }

    private fun onBindFailed(nowMs: Long): List<ShizukuEffect> {
        val p = phase as? Phase.Connecting ?: return emptyList()
        return onAttemptFailed(p, nowMs)
    }

    private fun onAttemptFailed(p: Phase.Connecting, nowMs: Long): List<ShizukuEffect> {
        if (p.attempt >= MAX_BIND_TRIES) {
            return settle(ShizukuStatus.Error(COULD_NOT_CONNECT_MESSAGE))
        }
        val nextAttempt = p.attempt + 1
        phase = p.copy(attempt = nextAttempt, bindInFlight = false)
        return listOf(
            ShizukuEffect.ScheduleTimer(TimerToken.RETRY, backoffMs(nextAttempt)),
        )
    }

    private fun onPermissionResult(
        event: ShizukuEvent.PermissionResult,
    ): List<ShizukuEffect> {
        if (phase is Phase.Connected) return emptyList()
        return if (event.granted) {
            probeOnce()
        } else {
            settle(ShizukuStatus.PermissionRequired(event.apiVersion))
        }
    }

    private fun onTimer(token: TimerToken, nowMs: Long): List<ShizukuEffect> {
        val p = phase as? Phase.Connecting ?: return emptyList()
        return when (token) {
            // Grace expiry only changes what published() returns;
            // the adapter re-reads it after this event.
            TimerToken.GRACE_EXPIRY -> emptyList()
            TimerToken.RETRY -> if (p.bindInFlight) emptyList() else probeOnce()
        }
    }

    private fun settle(status: ShizukuStatus): List<ShizukuEffect> {
        phase = Phase.Settled(status)
        return listOf(
            ShizukuEffect.CancelTimer(TimerToken.GRACE_EXPIRY),
            ShizukuEffect.CancelTimer(TimerToken.RETRY),
        )
    }

    private fun probeOnce(): List<ShizukuEffect> {
        if (probeInFlight) return emptyList()
        probeInFlight = true
        return listOf(ShizukuEffect.Probe)
    }

    companion object {
        const val MIN_API_VERSION: Int = 11
        const val ADB_UID: Int = 2000

        /** Initial bind + retries per episode before one settled Error. */
        const val MAX_BIND_TRIES: Int = 6

        const val TOO_OLD_MESSAGE: String =
            "Shizuku is too old — update it (needs version 11 or newer)"
        const val COULD_NOT_CONNECT_MESSAGE: String =
            "Could not connect to Shizuku. Open Shizuku and try again."

        /** Capped exponential backoff: 500, 1000, 2000, 4000, 8000, 8000… */
        fun backoffMs(attempt: Int): Long {
            val shift = (attempt - 1).coerceIn(0, 4)
            return minOf(500L shl shift, 8_000L)
        }
    }
}
