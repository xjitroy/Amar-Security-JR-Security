package com.appcontrol.pro.v2.platform

import android.app.NotificationManager
import com.appcontrol.pro.ui.v2.render.RenderFixtures
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.InstallKind
import com.appcontrol.pro.v2.engine.InstallNotifyDecision
import com.appcontrol.pro.v2.engine.InstallNotifyPolicy
import com.appcontrol.pro.v2.engine.InstallOutcome
import com.appcontrol.pro.v2.engine.InstallScanIslandEvent
import com.appcontrol.pro.v2.engine.InstallScanLogic
import com.appcontrol.pro.v2.engine.ThreatCategory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.GraphicsMode

/**
 * Install-scan island tests (v2.1.4 Worker C, Jit 11:04):
 * - safe: calm island transient + auto-dismiss + Safe
 *   notification sent
 * - danger: red warning + tap opens details (+ malware
 *   extreme path)
 * - toggle matrix: live off / threat on -> danger alerts,
 *   safe island-silent; live on / threat off -> safe shows,
 *   danger red without the threat-alarm island
 * - danger preempts a showing safe-result island
 *
 * Direct against the landed Worker M/K contract
 * (InstallScanLogic, InstallNotifyPolicy, LiveIslandEngine
 * install results, DangerNotifier completion).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.LEGACY)
class InstallScanIslandTest {

    private val context get() = RuntimeEnvironment.getApplication()
    private val manager
        get() = context.getSystemService(NotificationManager::class.java)

    private fun malware(): Danger = RenderFixtures.malwareDanger()
    private fun warning(): Danger = RenderFixtures.oemRevocableDanger()

    /**
     * DangerNotifier's core (and its dedupe store) is a process
     * singleton: without isolation, whichever test notifies the
     * shared malware fixture first suppresses every later test's
     * extreme alert as a dedupe repeat. Resetting the core
     * rebinds it to this method's Application (fresh dedupe),
     * mirroring a phone where this install is the first alert.
     */
    private fun resetDangerNotifierCore() {
        val field = DangerNotifier::class.java.getDeclaredField("core")
        field.isAccessible = true
        field.set(DangerNotifier, null)
    }

    private fun safeEvent(
        pkg: String = "com.example.new",
        label: String = "New App",
    ): InstallScanIslandEvent = InstallScanLogic.islandEvent(
        packageName = pkg,
        appLabel = label,
        kind = InstallKind.FRESH_INSTALL,
        visibleDangers = emptyList(),
        checkedAtMs = 1_000,
    )

    private fun dangerEvent(dangers: List<Danger>): InstallScanIslandEvent =
        InstallScanLogic.islandEvent(
            packageName = dangers.first().app!!.packageName,
            appLabel = dangers.first().app!!.label,
            kind = InstallKind.FRESH_INSTALL,
            visibleDangers = dangers,
            checkedAtMs = 1_000,
        )

    private fun fact(danger: Danger): InstallDangerFact = InstallDangerFact(
        dangerId = danger.id,
        kind = danger.kind,
        category = com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
            .categoryFor(danger),
        packageName = danger.app?.packageName,
        appLabel = danger.app?.label,
    )

    private fun engine(): LiveIslandEngine {
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0)
        engine.onIslandEnabled(true, 0)
        return engine
    }

    // -- Classification + notify policy -----------------------------------------

    @Test
    fun classificationAndPriorities() {
        assertEquals(InstallOutcome.SAFE, InstallScanLogic.classify(emptyList()))
        assertEquals(
            InstallOutcome.RISKY_WARNING,
            InstallScanLogic.classify(listOf(warning())),
        )
        assertEquals(
            InstallOutcome.MALWARE,
            InstallScanLogic.classify(listOf(warning(), malware())),
        )
        assertEquals(0, safeEvent().islandPriority)
        assertNull(safeEvent().primaryDangerId)
        assertEquals(2, dangerEvent(listOf(malware())).islandPriority)
        assertEquals(
            malware().id,
            InstallScanLogic.primaryDanger(listOf(warning(), malware()))?.id,
        )
    }

    @Test
    fun notifyPolicyAlwaysSurfacesResult() {
        assertEquals(
            InstallNotifyDecision.POST_SAFE,
            InstallNotifyPolicy.decide(InstallOutcome.SAFE, 0, true),
        )
        assertEquals(
            InstallNotifyDecision.DANGER_ALREADY_POSTED,
            InstallNotifyPolicy.decide(InstallOutcome.MALWARE, 1, true),
        )
        assertEquals(
            InstallNotifyDecision.POST_STILL_NEEDS_ATTENTION,
            InstallNotifyPolicy.decide(InstallOutcome.RISKY_WARNING, 0, true),
        )
        assertEquals(
            InstallNotifyDecision.SUPPRESSED_BY_USER_SETTING,
            InstallNotifyPolicy.decide(InstallOutcome.SAFE, 0, false),
        )
    }

    // -- Safe path ----------------------------------------------------------------

    @Test
    fun safeInstallShowsCalmTransientAndAutoDismisses() {
        val engine = engine()
        val result = engine.onInstallScanResult(safeEvent(), emptyList(), 1_000)
        val state = result.state as? LiveIslandUiState.InstallSafe
        assertNotNull("calm Safe transient shows: ${result.state}", state)
        assertEquals("New App", state!!.appLabel)
        // Auto-dismiss after the transient window.
        val after = engine.onTimer(1_000 + LiveIslandEngine.INSTALL_SAFE_MS + 1)
        assertFalse(
            "safe transient auto-dismisses",
            after.state is LiveIslandUiState.InstallSafe,
        )
    }

    @Test
    fun safeInstallSendsSafeNotificationAndEmitsEvent() {
        manager.cancelAll()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                emptyList(),
                com.appcontrol.pro.v2.engine.DangerSource.INSTALL_SCAN,
                com.appcontrol.pro.v2.engine.ResolveScope.Package(
                    "com.example.new",
                ),
            )
        }
        val posted = Shadows.shadowOf(manager).allNotifications
        val safe = posted.firstOrNull { notification ->
            val text = (
                notification.extras.getCharSequence("android.title")
                    ?.toString().orEmpty() +
                    notification.extras.getCharSequence("android.text")
                        ?.toString().orEmpty()
                ).lowercase()
            text.contains("safe") || text.contains("no malware")
        }
        assertNotNull("Safe notification sent: $posted", safe)
        assertFalse(
            "calm channel, never malware alarm",
            safe!!.channelId.startsWith("malware_alerts"),
        )
        val event = InstallIslandEvents.events.value
        assertNotNull("island result event emitted", event)
        assertEquals(InstallOutcome.SAFE, event!!.outcome)
    }

    // -- Danger path ---------------------------------------------------------------

    @Test
    fun dangerInstallWarnsRedWithDetailsTapTarget() {
        val engine = engine()
        val danger = warning()
        val result = engine.onInstallScanResult(
            dangerEvent(listOf(danger)), listOf(fact(danger)), 1_000,
        )
        val state = result.state as? LiveIslandUiState.Warning
        assertNotNull("danger warns: ${result.state}", state)
        val content = LiveIslandContentBuilder.build(
            state!!, AndroidLiveIslandStrings(context),
        )!!
        assertEquals(LiveIslandContentBuilder.COLOR_DANGER, content.colorArgb)
        assertEquals(
            "tap opens the install finding's details",
            "install:${danger.id}",
            content.tapTarget.entryKey,
        )
        // #12: after the warning window the install finding
        // persists as a SCAN threat (shield count), never in
        // the network-review badge.
        val later = engine.onTimer(1_000 + 11_000)
        val live = later.state as? LiveIslandUiState.Live
        assertNotNull(live)
        assertEquals(null, live!!.badge)
        assertEquals(1, live.scanThreatCount)
    }

    @Test
    fun malwareInstallTakesExtremePath() {
        resetDangerNotifierCore()
        DangerNotifier.beginInstallScan("com.fakebank.app")
        manager.cancelAll()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                listOf(malware()),
                com.appcontrol.pro.v2.engine.DangerSource.INSTALL_SCAN,
                com.appcontrol.pro.v2.engine.ResolveScope.Package(
                    "com.fakebank.app",
                ),
            )
        }
        val posted = Shadows.shadowOf(manager).allNotifications
        val extreme = posted.firstOrNull {
            it.channelId.startsWith("malware_alerts")
        }
        assertNotNull("malware extreme alert posts", extreme)
        assertNotNull("tap opens details", extreme!!.contentIntent)
        val event = InstallIslandEvents.events.value
        assertEquals(InstallOutcome.MALWARE, event?.outcome)
        assertEquals(malware().id, event?.primaryDangerId)
        // Threat island eligibility: malware priority.
        assertEquals(
            IslandStateMachine.PRIORITY_MALWARE,
            IslandStateMachine.priorityOf(malware()),
        )
    }

    @Test
    fun dangerPreemptsSafeResultIsland() {
        val engine = engine()
        engine.onInstallScanResult(safeEvent(), emptyList(), 1_000)
        assertTrue(
            engine.currentState(1_000) is LiveIslandUiState.InstallSafe,
        )
        val danger = warning()
        val result = engine.onInstallScanResult(
            dangerEvent(listOf(danger)), listOf(fact(danger)), 2_000,
        )
        assertTrue(
            "danger preempts the safe transient: ${result.state}",
            result.state is LiveIslandUiState.Warning,
        )
        // A later safe result never shows over the unresolved danger.
        val safeAgain = engine.onInstallScanResult(
            safeEvent("com.example.other", "Other App"), emptyList(), 3_000,
        )
        assertFalse(
            "safe dropped behind active danger",
            safeAgain.state is LiveIslandUiState.InstallSafe,
        )
        // Threat-island dismissal also clears the safe transient.
        val engine2 = engine()
        engine2.onInstallScanResult(safeEvent(), emptyList(), 1_000)
        val dismissed = engine2.onInstallSafeDismissed(1_500)
        assertFalse(dismissed.state is LiveIslandUiState.InstallSafe)
    }

    // -- Toggle matrix ---------------------------------------------------------------

    @Test
    fun liveOffThreatOnDangerAlertsSafeIslandSilent() {
        // Live island off: engine hidden even for install results.
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0)
        engine.onIslandEnabled(false, 0)
        val safeResult = engine.onInstallScanResult(
            safeEvent(), emptyList(), 1_000,
        )
        assertTrue(
            "safe island-silent with live off: ${safeResult.state}",
            safeResult.state is LiveIslandUiState.Hidden,
        )
        // Threat island on: danger still alerts (state machine
        // + tiered notification).
        assertTrue(IslandStateMachine.shouldShow(malware(), true, true))
        resetDangerNotifierCore()
        DangerNotifier.beginInstallScan("com.fakebank.app")
        manager.cancelAll()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                listOf(malware()),
                com.appcontrol.pro.v2.engine.DangerSource.INSTALL_SCAN,
                com.appcontrol.pro.v2.engine.ResolveScope.Package(
                    "com.fakebank.app",
                ),
            )
        }
        assertTrue(
            "danger alerts with live island off",
            Shadows.shadowOf(manager).allNotifications.isNotEmpty(),
        )
        // Safe notification still posts (notification != island).
        manager.cancelAll()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                emptyList(),
                com.appcontrol.pro.v2.engine.DangerSource.INSTALL_SCAN,
                com.appcontrol.pro.v2.engine.ResolveScope.Package(
                    "com.example.new",
                ),
            )
        }
        assertTrue(
            "safe notification still sent with live island off",
            Shadows.shadowOf(manager).allNotifications.isNotEmpty(),
        )
    }

    @Test
    fun liveOnThreatOffSafeShowsDangerRedWithoutThreatAlarm() {
        // Threat island off: threat surface silent.
        assertFalse(IslandStateMachine.shouldShow(malware(), false, true))
        // Live on: safe transient shows.
        val engine = engine()
        val safeResult = engine.onInstallScanResult(
            safeEvent(), emptyList(), 1_000,
        )
        assertTrue(safeResult.state is LiveIslandUiState.InstallSafe)
        // Danger red via the live surface (no threat-alarm island).
        val danger = warning()
        val dangerResult = engine.onInstallScanResult(
            dangerEvent(listOf(danger)), listOf(fact(danger)), 2_000,
        )
        val content = LiveIslandContentBuilder.build(
            dangerResult.state, AndroidLiveIslandStrings(context),
        )!!
        assertEquals(LiveIslandContentBuilder.COLOR_DANGER, content.colorArgb)
        assertEquals(
            ThreatCategory.WARNING,
            com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
                .categoryFor(danger),
        )
    }

    @Test
    fun updateCheckSurfacesSameAsInstall() {
        val updateEvent = InstallScanLogic.islandEvent(
            packageName = "com.example.new",
            appLabel = "New App",
            kind = InstallKind.UPDATE,
            visibleDangers = emptyList(),
            checkedAtMs = 5_000,
        )
        assertEquals(InstallOutcome.SAFE, updateEvent.outcome)
        assertEquals(InstallKind.UPDATE, updateEvent.kind)
        assertEquals(
            InstallKind.UPDATE,
            InstallScanLogic.kindForBroadcast(
                "android.intent.action.PACKAGE_ADDED", true,
            ),
        )
        assertEquals(
            InstallKind.FRESH_INSTALL,
            InstallScanLogic.kindForBroadcast(
                "android.intent.action.PACKAGE_ADDED", false,
            ),
        )
        assertEquals(
            DangerKind.SENSITIVE_COMBO, warning().kind,
        )
    }
}
