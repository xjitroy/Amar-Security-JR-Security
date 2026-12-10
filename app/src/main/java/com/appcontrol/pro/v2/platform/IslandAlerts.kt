package com.appcontrol.pro.v2.platform

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.appcontrol.pro.MainActivity
import com.appcontrol.pro.R
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.AlertTier
import com.appcontrol.pro.v2.engine.DangerTierMapping
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** Dynamic Island alert preference (default ON where supported). */
object IslandSettings {
    private const val PREFS_NAME = "island_alerts"
    private const val KEY_ENABLED = "enabled"

    fun isEnabled(context: Context): Boolean =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_ENABLED, true)

    fun setEnabled(context: Context, enabled: Boolean) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ENABLED, enabled).apply()
    }
}

/**
 * Pure island state machine (unit-tested): only the most important
 * detections are island-eligible; a shown island expires after
 * [ISLAND_DURATION_MS] and the alert continues as the normal tiered
 * notification (which is always posted separately).
 *
 * MALWARE-category detections (v2.1.2) are eligible at the highest
 * priority: a malware island preempts a showing non-malware
 * island, and a non-malware detection never preempts a showing
 * malware island. The 10 s window and the settings toggle are
 * unchanged.
 */
object IslandStateMachine {

    const val ISLAND_DURATION_MS: Long = 10_000L

    /** Island priority of a MALWARE-category detection (highest). */
    const val PRIORITY_MALWARE = 2

    /** Island priority of any other eligible detection. */
    const val PRIORITY_STANDARD = 1

    /** Install Safe transient priority: below every danger surface. */
    const val PRIORITY_SAFE = 0

    /** How long an install Safe transient stays on the island. */
    const val SAFE_DURATION_MS: Long = 4_000L

    sealed interface State {
        data object Idle : State
        data class Showing(
            val dangerId: String,
            val expiresAtMs: Long,
            val priority: Int = PRIORITY_STANDARD,
        ) : State
    }

    /**
     * MALWARE-category detections, THREAT-tier detections and
     * CRITICAL severities only — never routine warnings.
     */
    fun isEligible(danger: Danger): Boolean =
        com.appcontrol.pro.v2.engine.ThreatCategoryClassifier.isMalware(danger) ||
            DangerTierMapping.tierFor(danger) == AlertTier.THREAT ||
            danger.severity == DangerSeverity.CRITICAL

    /** Island priority: malware outranks every other eligible detection. */
    fun priorityOf(danger: Danger): Int =
        if (com.appcontrol.pro.v2.engine.ThreatCategoryClassifier.isMalware(danger)) {
            PRIORITY_MALWARE
        } else {
            PRIORITY_STANDARD
        }

    fun onShow(current: State, danger: Danger, nowMs: Long): State {
        if (!isEligible(danger)) return current
        val priority = priorityOf(danger)
        // A showing island is replaced only by an equal-or-higher
        // priority detection: malware preempts, warnings never
        // preempt malware.
        if (current is State.Showing && priority < current.priority) return current
        return State.Showing(danger.id, nowMs + ISLAND_DURATION_MS, priority)
    }

    /** Returns the next state; [State.Idle] once the 10 s window passed. */
    fun onTick(current: State, nowMs: Long): State = when (current) {
        is State.Showing -> if (nowMs >= current.expiresAtMs) State.Idle else current
        State.Idle -> State.Idle
    }

    fun shouldShow(
        danger: Danger,
        settingEnabled: Boolean,
        promotedSupported: Boolean,
    ): Boolean = settingEnabled && promotedSupported && isEligible(danger)

    /**
     * Install Safe transient (Worker M → K contract): shows
     * only while no threat island is showing. A Safe result
     * never preempts, delays or demotes a danger surface; the
     * calm Safe notification stands regardless.
     */
    fun canShowSafe(current: State, nowMs: Long): Boolean =
        onTick(current, nowMs) is State.Idle
}

/**
 * Island repost throttle (v2.1.4, Worker F latency/battery
 * standard for island surfaces): updates are event-driven (a
 * detection event, never a poll), reposts are capped at one per
 * second, and a MALWARE detection preempts immediately — danger
 * never waits behind a throttle window. A deferred standard
 * update posts on the trailing edge with the latest content, so
 * throttling delays cosmetics, never the alert itself (the
 * tiered notification always posts separately and instantly).
 */
object IslandThrottle {

    /** Minimum gap between island reposts (≤1/sec). */
    const val MIN_REPOST_INTERVAL_MS: Long = 1_000L

    sealed interface Decision {
        data object PostNow : Decision
        data class Defer(val delayMs: Long) : Decision
    }

    fun decide(nowMs: Long, lastPostMs: Long, priority: Int): Decision {
        if (priority >= IslandStateMachine.PRIORITY_MALWARE) {
            return Decision.PostNow
        }
        if (lastPostMs <= 0L) return Decision.PostNow
        val elapsed = nowMs - lastPostMs
        return if (elapsed >= MIN_REPOST_INTERVAL_MS) {
            Decision.PostNow
        } else {
            Decision.Defer(MIN_REPOST_INTERVAL_MS - elapsed)
        }
    }
}

/**
 * Dynamic Island / Origin Island threat alerts via Android 16 Live
 * Updates (promoted ongoing notifications). OEM surfaces — Vivo
 * Origin Island, Samsung Now Bar, Pixel status chips — render
 * promoted ongoing notifications where supported; everywhere else
 * this is a no-op and the normal tiered alert (heads-up) stands.
 *
 * Honest limit: whether the island actually renders depends on the
 * phone's Android/OEM support. The API guarantees the promoted
 * notification is posted; the island presentation is the OEM's.
 */
object IslandAlerts {

    private const val CHANNEL_ID = "acp_island_alerts"
    private const val NOTIF_ID = 6400

    /** Install Safe transient id (never replaces a threat island). */
    private const val SAFE_NOTIF_ID = 6401
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Live island state (preemption + expiry decisions). */
    @Volatile
    private var state: IslandStateMachine.State = IslandStateMachine.State.Idle

    /** Generation counter: only the latest show's timer may cancel the island. */
    @Volatile
    private var generation: Long = 0L

    private val _threatWindow =
        kotlinx.coroutines.flow.MutableStateFlow(false)

    /**
     * True while a threat island alert is inside its 10 s window
     * (v2.1.4 seam for the Live Monitoring Island): the live island
     * demotes during the window so the threat alert owns the island
     * surface, then resumes. This is behavior composition only —
     * the two systems' toggles and state machines stay independent.
     */
    val threatWindow: kotlinx.coroutines.flow.StateFlow<Boolean> =
        _threatWindow.asStateFlow()

    /** Last island notify() time (v2.1.4 repost throttle). */
    @Volatile
    private var lastPostMs: Long = 0L

    /** Latest standard-priority show deferred by the throttle. */
    @Volatile
    private var pendingDanger: Danger? = null

    /** Only the latest deferred post may fire. */
    @Volatile
    private var postGeneration: Long = 0L

    /** True when this phone can render promoted (Live Update) notifications. */
    fun isSupported(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < 36) return false
        val nm = context.getSystemService(NotificationManager::class.java) ?: return false
        return runCatching { nm.canPostPromotedNotifications() }.getOrDefault(false)
    }

    /**
     * Shows [danger] on the island for 10 seconds when eligible,
     * enabled and supported. The normal tiered notification is posted
     * by DangerNotifier independently and remains after the island.
     *
     * Preemption follows [IslandStateMachine]: malware preempts a
     * showing standard island; a standard detection never cuts a
     * malware island short. Each accepted show restarts the full
     * 10 s window (generation-guarded timer).
     */
    fun maybeShow(context: Context, danger: Danger) {
        val appContext = context.applicationContext
        val supported = isSupported(appContext)
        if (!IslandStateMachine.shouldShow(danger, IslandSettings.isEnabled(appContext), supported)) {
            return
        }
        val nowMs = System.currentTimeMillis()
        val accepted = synchronized(this) {
            val ticked = IslandStateMachine.onTick(state, nowMs)
            val shown = IslandStateMachine.onShow(ticked, danger, nowMs)
            if (shown == ticked) {
                state = ticked
                false // preempted: current island keeps its window
            } else {
                state = shown
                true
            }
        }
        if (!accepted) return
        // A threat island outranks any Safe transient at once.
        cancelInstallSafe(appContext)
        // The threat alert owns the island surface from
        // acceptance (the live island demotes now), even when
        // the repost itself is throttle-deferred below.
        _threatWindow.value = true
        // v2.1.4 repost throttle: state-machine acceptance (who
        // owns the island + the 10 s window) is unchanged; only
        // the notify() posting is rate-limited to ≤1/sec, with
        // MALWARE preempting instantly and standard updates
        // trailing with the latest content. The tiered alert
        // notification is posted separately and never throttled.
        val priority = IslandStateMachine.priorityOf(danger)
        when (val decision = IslandThrottle.decide(nowMs, lastPostMs, priority)) {
            IslandThrottle.Decision.PostNow -> {
                synchronized(this) {
                    pendingDanger = null
                    postGeneration++
                }
                postIsland(appContext, danger)
            }
            is IslandThrottle.Decision.Defer -> {
                val myPostGeneration = synchronized(this) {
                    pendingDanger = danger
                    ++postGeneration
                }
                scope.launch {
                    delay(decision.delayMs)
                    val toPost = synchronized(this@IslandAlerts) {
                        if (postGeneration == myPostGeneration) {
                            pendingDanger.also { pendingDanger = null }
                        } else {
                            null
                        }
                    }
                    // Post only if the island is still showing
                    // (not expired/cancelled meanwhile).
                    if (toPost != null &&
                        state is IslandStateMachine.State.Showing
                    ) {
                        postIsland(appContext, toPost)
                    }
                }
            }
        }
        // 10 seconds on the island, then the normal notification
        // carries on. Generation-guarded: a newer show (preemption
        // or a fresh malware detection) restarts the window and
        // this timer must not cancel it early.
        val myGeneration = synchronized(this) { ++generation }
        scope.launch {
            delay(IslandStateMachine.ISLAND_DURATION_MS)
            val expired = synchronized(this@IslandAlerts) {
                if (generation == myGeneration) {
                    state = IslandStateMachine.onTick(
                        state, System.currentTimeMillis(),
                    )
                    state is IslandStateMachine.State.Idle
                } else {
                    false
                }
            }
            if (expired) {
                _threatWindow.value = false
                runCatching { NotificationManagerCompat.from(appContext).cancel(NOTIF_ID) }
            }
        }
    }

    /** Only the latest Safe transient's timer may cancel it. */
    @Volatile
    private var safeGeneration: Long = 0L

    /**
     * Brief calm island transient for a Safe install result
     * (Worker M → K contract, [InstallScanIslandEvent]
     * PRIORITY_SAFE): posts only while the threat island is
     * idle, expires after [IslandStateMachine.SAFE_DURATION_MS],
     * and is cancelled at once if a threat island takes the
     * surface. Battery-light: one post, one timer, no polling.
     * No-op where promoted notifications are unsupported (the
     * Safe notification already stands).
     */
    fun maybeShowInstallSafe(
        context: Context,
        event: com.appcontrol.pro.v2.engine.InstallScanIslandEvent,
    ) {
        // Compatibility shim: the Safe transient lives on the
        // Live Monitoring Island (shown only while that island
        // is enabled, independent of this threat toggle) —
        // Worker K's 11:04 steer. Route there.
        LiveIsland.onInstallScanResult(
            context.applicationContext, event, emptyList(),
        )
    }

    /** Cancels a showing Safe transient (threat island took the surface). */
    fun cancelInstallSafe(context: Context) {
        synchronized(this) { safeGeneration++ }
        runCatching {
            NotificationManagerCompat.from(context.applicationContext)
                .cancel(SAFE_NOTIF_ID)
        }
        runCatching { LiveIsland.dismissInstallSafe(context.applicationContext) }
    }

    /**
     * Toggle OFF takes visible effect in the tap frame (v2.1.4):
     * a showing island is cancelled immediately instead of
     * lingering until its 10 s expiry, and pending timers/posts
     * are generation-invalidated.
     */
    fun cancelNow(context: Context) {
        synchronized(this) {
            state = IslandStateMachine.State.Idle
            generation++
            postGeneration++
            pendingDanger = null
        }
        // Release the island surface at once: the generation bump
        // above invalidates the expiry timer that would normally
        // clear this, and the live island must re-promote now.
        _threatWindow.value = false
        runCatching {
            NotificationManagerCompat.from(context.applicationContext).cancel(NOTIF_ID)
        }
    }

    /** Builds + posts the island notification for an accepted show. */
    private fun postIsland(appContext: Context, danger: Danger) {
        lastPostMs = System.currentTimeMillis()
        ensureChannel(appContext)
        // Tap → Threat Details for this exact danger: same extras
        // as the threat notification (id + kind + package +
        // open-dangers), so island and notification taps resolve
        // identically, cold start included.
        val link = com.appcontrol.pro.v2.engine.ThreatDeepLink.forDanger(danger)
        val openIntent = PendingIntent.getActivity(
            appContext,
            danger.id.hashCode(),
            Intent(appContext, MainActivity::class.java).apply {
                putExtra(
                    com.appcontrol.pro.v2.engine.ThreatDeepLink.EXTRA_DANGER_ID,
                    link.dangerId,
                )
                putExtra(
                    com.appcontrol.pro.v2.engine.ThreatDeepLink.EXTRA_DANGER_KIND,
                    link.kind.name,
                )
                link.packageName?.let {
                    putExtra(
                        com.appcontrol.pro.v2.engine.ThreatDeepLink.EXTRA_PACKAGE, it,
                    )
                }
                if (link.openDangers) {
                    putExtra(RemovalActions.EXTRA_OPEN_DANGERS, true)
                }
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val appLabel = danger.app?.label ?: appContext.getString(R.string.app_name)
        // MALWARE-category detections get the extreme island
        // treatment (v2.1.2): malware title, MALWARE short text,
        // red accent, max priority. The warning sound + vibration
        // come from the malware notification channel — the island
        // channel itself stays silent so the alert never doubles.
        val isMalware = com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
            .isMalware(danger)
        val notification = NotificationCompat.Builder(appContext, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(
                appContext.getString(
                    if (isMalware) R.string.v212_island_malware_title
                    else R.string.v211_island_title,
                ),
            )
            .setContentText(
                appContext.getString(
                    R.string.v211_island_text_fmt, appLabel, danger.title,
                ),
            )
            .setOngoing(true)
            .setAutoCancel(true)
            .setRequestPromotedOngoing(true)
            .setShortCriticalText(
                if (isMalware) {
                    appContext.getString(R.string.v212_island_malware_short)
                } else {
                    appLabel.take(12)
                },
            )
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setPriority(
                if (isMalware) NotificationCompat.PRIORITY_MAX
                else NotificationCompat.PRIORITY_HIGH,
            )
            .apply {
                if (isMalware) setColor(android.graphics.Color.rgb(183, 28, 28))
            }
            .setContentIntent(openIntent)
            .build()
        runCatching {
            NotificationManagerCompat.from(appContext).notify(NOTIF_ID, notification)
        }
    }

    /**
     * Creates the island channel. Also called early by
     * [NotificationChannels.ensureAll] so the channel exists in system
     * settings before the notification-permission request.
     */
    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.v211_island_channel_name),
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                // Silent by design (v2.1.2): the island is a visual
                // surface; alert sound/vibration come from the
                // threat/malware notification posted alongside it,
                // so the user never hears the alert twice. Applies
                // at first creation; existing installs keep their
                // channel settings (Android freezes them).
                setSound(null, null)
                enableVibration(false)
            },
        )
    }
}
