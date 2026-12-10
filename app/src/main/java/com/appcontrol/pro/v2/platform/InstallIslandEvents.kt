package com.appcontrol.pro.v2.platform

import android.content.Context
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.engine.InstallScanIslandEvent
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Install-scan island event emission (v2.1.4, Worker M →
 * Worker K).
 *
 * On every completed install/update check exactly one
 * [InstallScanIslandEvent] is emitted here, in addition to
 * the always-sent result notification:
 *
 * - [events] is the consumption seam (latest event with its
 *   outcome, finding references and priority).
 * - The result renders on the Live Monitoring Island
 *   ([LiveIsland.onInstallScanResult]): Safe is a brief calm
 *   transient shown only while the Live Island is enabled
 *   and dropped behind any active danger; danger warns red
 *   and badges until resolved. The threat island keeps its
 *   own independent rules (DangerNotifier routes eligible
 *   detections there separately) — Safe never forces either
 *   island on.
 *
 * Emission is synchronous and allocation-light (one StateFlow
 * update + one engine event): no polling, no wake lock, safe
 * to call from the scan worker / notifier.
 */
object InstallIslandEvents {

    private val _events = MutableStateFlow<InstallScanIslandEvent?>(null)

    /** Latest install-scan island event (consumption seam). */
    val events: StateFlow<InstallScanIslandEvent?> = _events.asStateFlow()

    /**
     * Emits [event] for the completed check. [primaryDanger]
     * is the event's primary finding (null when SAFE);
     * [dangers] carries every visible finding for badge
     * counts (defaults to the primary alone — LiveIsland
     * enriches the rest from the persisted report).
     */
    fun emit(
        context: Context,
        event: InstallScanIslandEvent,
        primaryDanger: Danger?,
        dangers: List<Danger> = listOfNotNull(primaryDanger),
    ) {
        val appContext = context.applicationContext
        _events.value = event
        runCatching {
            LiveIsland.onInstallScanResult(appContext, event, dangers)
        }
    }
}
