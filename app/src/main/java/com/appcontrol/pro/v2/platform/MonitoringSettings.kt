package com.appcontrol.pro.v2.platform

import android.content.Context

/**
 * Network Monitoring user switch (Jit, 8 Dec 00:43): default ON;
 * Jit can turn it OFF. OFF stops traffic tracking cleanly; scan /
 * background threat detection continues independently.
 */
object MonitoringSettings {

    private const val PREFS_NAME = "monitoring_settings_v211"
    private const val KEY_ENABLED = "monitoring_enabled"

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

/** Pure monitoring-switch policy (unit-tested). */
object MonitoringPolicy {

    enum class OffAction {
        /** Monitoring-only mode: stop the service + notification. */
        STOP_SERVICE,

        /** Global VPN active: tunnel + firewall stay; tracking pauses. */
        KEEP_SERVICE_PAUSE_TRACKING,
    }

    fun offAction(egressActive: Boolean): OffAction =
        if (egressActive) OffAction.KEEP_SERVICE_PAUSE_TRACKING
        else OffAction.STOP_SERVICE

    /** Auto-start on launch/boot only when enabled + consent granted. */
    fun shouldAutoStart(enabled: Boolean, consentGranted: Boolean): Boolean =
        enabled && consentGranted

    /** Flow recording + monitoring alerts run only while enabled. */
    fun shouldRecordFlows(enabled: Boolean): Boolean = enabled
}

/**
 * Single source of truth for Network Monitoring UI state (v2.1.2).
 *
 * v2.1.1 divergence: the dashboard switch was bound to the user
 * preference (default ON) while the Network Monitoring screen toggle
 * was bound to the actual service state, so the dashboard could show
 * ON while monitoring was really off. Every surface (dashboard card,
 * Network Monitoring screen, Global VPN screen, persistent
 * notification) now derives its display from [MonitoringSnapshot],
 * which is computed from the ACTUAL service state. The preference is
 * only the user's intent input to start/stop — never display truth.
 */
enum class MonitoringStatus {
    /** Service running and flows are being tracked. */
    ON,

    /** Service start in progress. */
    STARTING,

    /**
     * Service running (Global VPN tunnel + firewall protections
     * active) but the user paused traffic tracking. Turning
     * monitoring off never stops an active Global VPN tunnel.
     */
    PAUSED,

    /** User turned monitoring off and the service is stopped. */
    OFF,

    /**
     * User intent is ON but the service is not running (VPN consent
     * not granted yet, service stopped, or start still owed). The UI
     * must show Off — never the preference's ON.
     */
    NEEDS_START,

    /** Another VPN took over / consent withdrawn. */
    REVOKED,

    /** Service start failed. */
    ERROR,
}

/** Immutable monitoring display state derived from actual service state. */
data class MonitoringSnapshot(
    val status: MonitoringStatus,
    /** The unified VPN service/engine is actually running. */
    val serviceRunning: Boolean,
    /** Flows are being tracked right now (service running + intent on). */
    val monitoringActive: Boolean,
    /**
     * Inbuilt threat/browser protections are enforcing right now.
     * True whenever the service runs — including while tracking is
     * paused under an active Global VPN tunnel.
     */
    val protectionsActive: Boolean,
    /** User intent (preference). Input to start/stop only. */
    val userEnabled: Boolean,
    /** A Global VPN session is active (not Idle). */
    val egressActive: Boolean,
    val sinceMs: Long? = null,
    val message: String? = null,
) {
    val isOn: Boolean get() = status == MonitoringStatus.ON
    val isStarting: Boolean get() = status == MonitoringStatus.STARTING

    /** The monitoring toggle position: on only when really tracking. */
    val toggleChecked: Boolean get() = monitoringActive || isStarting
}

/** Pure derivation of [MonitoringSnapshot] (unit-tested). */
object MonitoringStateDerivation {

    /** Controller lifecycle kinds, decoupled from the controller type. */
    enum class ServicePhase { OFF, STARTING, ON, REVOKED, ERROR }

    fun derive(
        phase: ServicePhase,
        userEnabled: Boolean,
        serviceRunning: Boolean,
        egressActive: Boolean,
        sinceMs: Long? = null,
        message: String? = null,
    ): MonitoringSnapshot {
        // Actual service state wins over the controller phase: a
        // service that is not running can never display as ON, and a
        // running service (e.g. started for Global VPN) always counts
        // its protections as active.
        val running = serviceRunning
        val status = when {
            phase == ServicePhase.STARTING -> MonitoringStatus.STARTING
            phase == ServicePhase.REVOKED -> MonitoringStatus.REVOKED
            phase == ServicePhase.ERROR -> MonitoringStatus.ERROR
            running && userEnabled -> MonitoringStatus.ON
            running && !userEnabled -> MonitoringStatus.PAUSED
            !running && userEnabled -> MonitoringStatus.NEEDS_START
            else -> MonitoringStatus.OFF
        }
        return MonitoringSnapshot(
            status = status,
            serviceRunning = running,
            monitoringActive = running && userEnabled &&
                status != MonitoringStatus.STARTING,
            protectionsActive = running,
            userEnabled = userEnabled,
            egressActive = egressActive,
            sinceMs = if (running) sinceMs else null,
            message = message,
        )
    }
}
