package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.InfoNote

/**
 * Two-signal corroboration gate (Jit, 9 Dec 2026 12:29 IST):
 * a single weak reason must NEVER declare a threat. A
 * permission/behavior finding becomes a threat (Threats
 * listing, score deduction, alert) only when at least TWO
 * independent signals match for the same app — e.g. install
 * access + overlay access, sensitive permissions + heavy
 * background activity, many notifications + background data
 * excess. Single-signal findings become quiet info notes:
 * visible in the Info section, no deduction, no alert.
 *
 * Malware-database matches are exempt (red danger regardless
 * of signal count). Flagged-country findings are the network
 * decision surface (blocked + Allow/Keep Blocked), never
 * demoted here, but they corroborate other findings of the
 * same app. Device-posture findings are device-level and
 * exempt.
 */
object TwoSignalGate {

    /** Independent corroborating signal classes. */
    enum class Signal {
        PERM_INSTALL, PERM_OVERLAY, PERM_ALL_FILES,
        PERM_ACCESSIBILITY, PERM_DEVICE_ADMIN,
        PERM_LOCATION, PERM_SMS, PERM_CALL_LOG, PERM_CONTACTS,
        PERM_PHONE, PERM_MIC, PERM_CAMERA, PERM_MEDIA,
        PERM_OTHER_SENSITIVE,
        BG_ACTIVITY, BG_DATA, NOTIFICATIONS, BEHAVIOR,
        NETWORK_FLAGGED, SIDELOADED, HIDDEN,
    }

    data class Outcome(
        val dangers: List<Danger>,
        val infoNotes: List<InfoNote>,
    )

    /** Kinds that need corroboration to be threats. */
    val CORROBORATION_KINDS: Set<DangerKind> = setOf(
        DangerKind.SENSITIVE_COMBO,
        DangerKind.ACCESSIBILITY_ACTIVE,
        DangerKind.DEVICE_ADMIN_ACTIVE,
        DangerKind.EXCESS_NOTIFICATIONS,
        DangerKind.EXCESS_BG_DATA,
        DangerKind.EXCESS_BG_BATTERY,
        DangerKind.BEHAVIOR_ANOMALY,
        DangerKind.SIDELOADED_RISK,
        DangerKind.HIDDEN_APP,
        DangerKind.NETWORK_THREAT_FEED,
    )

    /**
     * Applies the gate: corroboration-requiring dangers whose
     * app shows fewer than two independent signals are demoted
     * to info notes; everything else passes through unchanged.
     */
    fun apply(dangers: List<Danger>): Outcome {
        if (dangers.isEmpty()) return Outcome(dangers, emptyList())
        val signals = signalsByPackage(dangers)
        val kept = mutableListOf<Danger>()
        val notes = mutableListOf<InfoNote>()
        for (danger in dangers) {
            if (needsCorroboration(danger)) {
                val count = signals[danger.app?.packageName]?.size ?: 0
                if (count < 2) {
                    notes += SafeListPolicy.infoNoteFor(danger)
                    continue
                }
            }
            kept += danger
        }
        return Outcome(kept, notes.distinctBy { it.id })
    }

    /** True when [danger] must be corroborated to be a threat. */
    fun needsCorroboration(danger: Danger): Boolean {
        if (danger.app == null) return false
        if (danger.kind !in CORROBORATION_KINDS) return false
        // Malware-grade evidence always declares (red danger).
        if (ThreatCategoryClassifier.categoryFor(danger) ==
            ThreatCategory.MALWARE
        ) {
            return false
        }
        return true
    }

    /** Independent signals per package across [dangers]. */
    fun signalsByPackage(dangers: List<Danger>): Map<String, Set<Signal>> {
        val byPackage = mutableMapOf<String, MutableSet<Signal>>()
        for (danger in dangers) {
            val pkg = danger.app?.packageName ?: continue
            byPackage.getOrPut(pkg) { mutableSetOf() } += signalsOf(danger)
        }
        return byPackage
    }

    /** Signals one danger contributes. */
    fun signalsOf(danger: Danger): Set<Signal> {
        val out = mutableSetOf<Signal>()
        when (danger.kind) {
            DangerKind.EXCESS_BG_BATTERY -> out += Signal.BG_ACTIVITY
            DangerKind.EXCESS_BG_DATA -> out += Signal.BG_DATA
            DangerKind.EXCESS_NOTIFICATIONS -> out += Signal.NOTIFICATIONS
            DangerKind.BEHAVIOR_ANOMALY -> out += Signal.BEHAVIOR
            DangerKind.FLAGGED_COUNTRY,
            DangerKind.NETWORK_THREAT_FEED -> out += Signal.NETWORK_FLAGGED
            DangerKind.SIDELOADED_RISK -> out += Signal.SIDELOADED
            DangerKind.HIDDEN_APP -> out += Signal.HIDDEN
            DangerKind.ACCESSIBILITY_ACTIVE -> out += Signal.PERM_ACCESSIBILITY
            DangerKind.DEVICE_ADMIN_ACTIVE -> out += Signal.PERM_DEVICE_ADMIN
            else -> Unit
        }
        val permissions = danger.permissionRisk?.drivingPermissions
            ?.takeIf { it.isNotEmpty() } ?: danger.targetPermissions
        for (permission in permissions) {
            permissionClassOf(permission)?.let { out += it }
        }
        return out
    }

    /** Risky permission class of one permission, or null. */
    fun permissionClassOf(permission: String): Signal? = when (permission) {
        "android.permission.REQUEST_INSTALL_PACKAGES" -> Signal.PERM_INSTALL
        "android.permission.SYSTEM_ALERT_WINDOW" -> Signal.PERM_OVERLAY
        "android.permission.MANAGE_EXTERNAL_STORAGE" -> Signal.PERM_ALL_FILES
        "android.permission.BIND_ACCESSIBILITY_SERVICE" -> Signal.PERM_ACCESSIBILITY
        "android.permission.BIND_DEVICE_ADMIN" -> Signal.PERM_DEVICE_ADMIN
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION" -> Signal.PERM_LOCATION
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.RECEIVE_MMS",
        "android.permission.RECEIVE_WAP_PUSH" -> Signal.PERM_SMS
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG" -> Signal.PERM_CALL_LOG
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS" -> Signal.PERM_CONTACTS
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.CALL_PHONE",
        "android.permission.ANSWER_PHONE_CALLS",
        "android.permission.PROCESS_OUTGOING_CALLS" -> Signal.PERM_PHONE
        "android.permission.RECORD_AUDIO" -> Signal.PERM_MIC
        "android.permission.CAMERA" -> Signal.PERM_CAMERA
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE" -> Signal.PERM_MEDIA
        "android.permission.BODY_SENSORS",
        "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.NEARBY_WIFI_DEVICES",
        "android.permission.QUERY_ALL_PACKAGES" -> Signal.PERM_OTHER_SENSITIVE
        else -> null
    }
}
