package com.appcontrol.pro.v2.platform

import android.app.NotificationManager
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import com.appcontrol.pro.ui.v2.render.RenderFixtures
import com.appcontrol.pro.v2.data.DeepLinkTarget
import com.appcontrol.pro.v2.data.OemFamily
import com.appcontrol.pro.v2.data.SettingsDeepLinks
import com.appcontrol.pro.v2.data.deepLinkCandidates
import com.appcontrol.pro.v2.engine.BackgroundSecurityGating
import com.appcontrol.pro.v2.engine.DangerHistoryLogic
import com.appcontrol.pro.v2.engine.DangerOutcome
import com.appcontrol.pro.v2.engine.PackageChangeDecision
import com.appcontrol.pro.v2.engine.RunHistoryEntry
import com.appcontrol.pro.v2.engine.RunOutcome
import com.appcontrol.pro.v2.engine.RunType
import com.appcontrol.pro.v2.engine.ResolveScope
import com.appcontrol.pro.v2.engine.SmartRunSettings
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.GraphicsMode

/**
 * Optimization coverage (v2.1.4 Worker C):
 * - install-scan: new install -> complete targeted scan ->
 *   Safe notification (safe case) / taxonomy alerts (danger
 *   cases); update -> same; boot catch-up for missed
 *   installs (diff plan); History record present
 *   (CHECKED_SAFE + targeted run entry).
 * - exact redirects: DNS lands on the Private DNS entry per
 *   OEM chain; Shizuku-connected -> auto-set path.
 * - battery: scheduled-work assertions (15-min diff poll
 *   gating, no full scan from a diff).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.LEGACY)
class OptimizationTest {

    private val context get() = RuntimeEnvironment.getApplication()

    /**
     * DangerNotifier's core (and its dedupe store) is a process
     * singleton: without isolation, whichever test notifies a
     * shared fixture first suppresses later tests' alerts as
     * dedupe repeats. Resetting the core rebinds it to this
     * method's Application (fresh dedupe), mirroring a phone
     * where this install is the first alert.
     */
    private fun resetDangerNotifierCore() {
        val field = DangerNotifier::class.java.getDeclaredField("core")
        field.isAccessible = true
        field.set(DangerNotifier, null)
    }

    // -- Install-scan decision + catch-up -------------------------------------

    @Test
    fun packageChangeDecisionScansInstallsAndUpdatesOnly() {
        assertTrue(
            PackageChangeDecision.shouldScan(
                Intent.ACTION_PACKAGE_ADDED, "com.example.new",
                "com.appcontrol.pro",
            ),
        )
        assertTrue(
            PackageChangeDecision.shouldScan(
                Intent.ACTION_PACKAGE_REPLACED, "com.example.new",
                "com.appcontrol.pro",
            ),
        )
        assertFalse(
            PackageChangeDecision.shouldScan(
                Intent.ACTION_PACKAGE_REMOVED, "com.example.new",
                "com.appcontrol.pro",
            ),
        )
        assertFalse(
            "own package never self-scans",
            PackageChangeDecision.shouldScan(
                Intent.ACTION_PACKAGE_ADDED, "com.appcontrol.pro",
                "com.appcontrol.pro",
            ),
        )
        assertFalse(
            PackageChangeDecision.shouldScan(
                Intent.ACTION_PACKAGE_ADDED, null, "com.appcontrol.pro",
            ),
        )
    }

    @Test
    fun receiverRoutesInstallAndUpdateToScan() {
        val scanned = mutableListOf<Pair<String, com.appcontrol.pro.v2.engine.InstallKind>>()
        val receiver = PackageChangeReceiver { pkg, kind ->
            scanned += pkg to kind
        }
        receiver.onReceive(
            context,
            Intent(Intent.ACTION_PACKAGE_ADDED).apply {
                data = Uri.parse("package:com.example.new")
            },
        )
        receiver.onReceive(
            context,
            Intent(Intent.ACTION_PACKAGE_REPLACED).apply {
                data = Uri.parse("package:com.example.new")
                putExtra(Intent.EXTRA_REPLACING, true)
            },
        )
        receiver.onReceive(
            context,
            Intent(Intent.ACTION_PACKAGE_REMOVED).apply {
                data = Uri.parse("package:com.example.old")
            },
        )
        assertEquals(
            listOf(
                "com.example.new" to com.appcontrol.pro.v2.engine.InstallKind.FRESH_INSTALL,
                "com.example.new" to com.appcontrol.pro.v2.engine.InstallKind.UPDATE,
            ),
            scanned,
        )
    }

    @Test
    fun bootCatchUpDiffPlanScansMissedInstallsAndUpdates() {
        val settings = SmartRunSettings(scanOnNewApp = true)
        val plan = BackgroundSecurityGating.diffPlan(
            newPackages = listOf("com.example.missed"),
            updatedPackages = listOf("com.example.updated"),
            removedPackages = listOf("com.example.gone"),
            settings = settings,
        )
        assertEquals(
            listOf("com.example.missed", "com.example.updated"),
            plan.packagesToScan,
        )
        assertEquals(listOf("com.example.gone"), plan.removedPackages)
        assertFalse(
            "a diff never triggers a full scan (schedule owns it)",
            plan.runFullSmartRun,
        )
        // Install checks off: no scans, removals still hygienic.
        val off = BackgroundSecurityGating.diffPlan(
            newPackages = listOf("com.example.missed"),
            updatedPackages = emptyList(),
            removedPackages = listOf("com.example.gone"),
            settings = SmartRunSettings(scanOnNewApp = false),
        )
        assertTrue(off.packagesToScan.isEmpty())
        assertEquals(listOf("com.example.gone"), off.removedPackages)
    }

    @Test
    fun scheduledWorkGating() {
        assertTrue(
            BackgroundSecurityGating.installChecksActive(
                SmartRunSettings(scanOnNewApp = true),
            ),
        )
        assertTrue(
            BackgroundSecurityGating.diffPollArmed(
                SmartRunSettings(scanOnNewApp = true),
            ),
        )
        assertFalse(
            BackgroundSecurityGating.diffPollArmed(
                SmartRunSettings(scanOnNewApp = false),
            ),
        )
        // Notifications gate alerts only, never scanning.
        assertFalse(
            BackgroundSecurityGating.notificationsActive(
                SmartRunSettings(notifyOnDanger = false),
            ),
        )
        assertTrue(
            BackgroundSecurityGating.installChecksActive(
                SmartRunSettings(scanOnNewApp = true, notifyOnDanger = false),
            ),
        )
    }

    // -- History records ---------------------------------------------------------

    @Test
    fun cleanInstallCheckRecordsCheckedSafeOncePerPackage() {
        val first = DangerHistoryLogic.recordInstallCheck(
            existing = emptyList(),
            packageName = "com.example.new",
            appLabel = "New App",
            versionCode = 1,
            isUpdate = false,
            nowMs = 1_000,
        )
        assertEquals(1, first.size)
        assertEquals(DangerOutcome.CHECKED_SAFE, first.single().outcome)
        // Update check refreshes the same record, never duplicates.
        val second = DangerHistoryLogic.recordInstallCheck(
            existing = first,
            packageName = "com.example.new",
            appLabel = "New App",
            versionCode = 2,
            isUpdate = true,
            nowMs = 2_000,
        )
        assertEquals(1, second.size)
        assertEquals(2L, second.single().installCheckVersion)
        assertTrue(second.single().installCheckUpdate)
        // A danger supersedes the safe record.
        val base = RenderFixtures.oemRevocableDanger()
        val danger = base.copy(
            app = base.app!!.copy(
                packageName = "com.example.new", label = "New App",
            ),
        )
        val afterDanger = DangerHistoryLogic.record(second, listOf(danger), 3_000)
        assertTrue(
            "danger supersedes CHECKED_SAFE",
            afterDanger.none { it.outcome == DangerOutcome.CHECKED_SAFE },
        )
        assertTrue(
            afterDanger.any { it.outcome == DangerOutcome.ACTIVE },
        )
    }

    @Test
    fun targetedRunHistoryRecordPresent() {
        val clean = RunHistoryEntry.targeted(
            finishedMs = 1_000,
            packageName = "com.example.new",
            detail = "New App",
            threatsFound = 0,
        )
        assertEquals(RunType.TARGETED, clean.type)
        assertEquals(RunOutcome.CLEAN, clean.outcome)
        val dangerous = RunHistoryEntry.targeted(
            finishedMs = 2_000,
            packageName = "com.example.new",
            detail = "New App",
            threatsFound = 2,
        )
        assertEquals(RunOutcome.THREATS_FOUND, dangerous.outcome)
        assertEquals(2, dangerous.threatsFound)
    }

    // -- Notifications: safe vs taxonomy alerts ------------------------------------

    @Test
    fun safeInstallScanPostsSafeNotification() {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.cancelAll()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                emptyList(),
                com.appcontrol.pro.v2.engine.DangerSource.INSTALL_SCAN,
                ResolveScope.Package("com.example.new"),
            )
        }
        val posted = Shadows.shadowOf(manager).allNotifications
        assertTrue(
            "clean install scan must post a Safe notification",
            posted.any { notification ->
                val text = (
                    notification.extras.getCharSequence("android.title")
                        ?.toString().orEmpty() +
                        notification.extras.getCharSequence("android.text")
                            ?.toString().orEmpty()
                    ).lowercase()
                text.contains("safe") || text.contains("no threats")
            },
        )
    }

    @Test
    fun dangerInstallScanPostsTaxonomyAlerts() {
        val manager = context.getSystemService(NotificationManager::class.java)
        resetDangerNotifierCore()
        DangerNotifier.beginInstallScan("com.fakebank.app")
        manager.cancelAll()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                listOf(RenderFixtures.malwareDanger()),
                com.appcontrol.pro.v2.engine.DangerSource.INSTALL_SCAN,
                ResolveScope.Package("com.fakebank.app"),
            )
        }
        val posted = Shadows.shadowOf(manager).allNotifications
        assertTrue(
            "malware install must alert on the malware channel",
            posted.any {
                it.channelId == SmartRunNotifications.CHANNEL_MALWARE ||
                    it.channelId.startsWith("malware_alerts")
            },
        )
        resetDangerNotifierCore()
        DangerNotifier.beginInstallScan("com.vivo.flashlight")
        manager.cancelAll()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                listOf(RenderFixtures.oemRevocableDanger()),
                com.appcontrol.pro.v2.engine.DangerSource.INSTALL_SCAN,
                ResolveScope.Package("com.vivo.flashlight"),
            )
        }
        val warningPosted = Shadows.shadowOf(manager).allNotifications
        assertTrue(
            "warning install must alert (non-malware channel)",
            warningPosted.isNotEmpty() && warningPosted.none {
                it.channelId.startsWith("malware_alerts")
            },
        )
    }

    // -- Exact redirects: Private DNS ----------------------------------------------

    @Test
    fun privateDnsChainLandsOnPrivateDnsEntryPerOem() {
        for (family in OemFamily.entries) {
            val candidates = deepLinkCandidates(
                DeepLinkTarget.PRIVATE_DNS, "", family,
            )
            assertTrue(candidates.isNotEmpty())
            // Exactness contract (Worker M): the chain leads
            // with the exact Private DNS entry screen — an
            // explicit, component-verified PrivateDnsSettings
            // activity where the fork has one, else the AOSP
            // Private DNS action. Either landing IS the Private
            // DNS hostname screen; component-first is at least
            // as exact as action-first, so pin exactness, not
            // order.
            val first = candidates.first()
            assertTrue(
                "$family: chain must lead with the exact Private " +
                    "DNS entry screen, was $first",
                first.componentClass?.endsWith(
                    "PrivateDnsSettingsActivity",
                ) == true ||
                    first.action ==
                    "android.settings.PRIVATE_DNS_SETTINGS",
            )
            assertTrue(
                "$family: AOSP Private DNS action present in chain",
                candidates.any {
                    it.action == "android.settings.PRIVATE_DNS_SETTINGS"
                },
            )
            assertTrue(
                "$family: never Settings home",
                candidates.none { it.action == Settings.ACTION_SETTINGS },
            )
            assertTrue(
                "$family: fallback is Network & internet (closest exact)",
                candidates.last().action == Settings.ACTION_WIRELESS_SETTINGS,
            )
        }
    }

    @Test
    fun privateDnsOpenLandsOnPrivateDnsActivity() {
        val shadow = Shadows.shadowOf(context.packageManager)
        shadow.addActivityIfNotPresent(
            android.content.ComponentName(
                "com.android.settings",
                "com.android.settings.network.PrivateDnsSettingsActivity",
            ),
        )
        shadow.addResolveInfoForIntent(
            Intent("android.settings.PRIVATE_DNS_SETTINGS"),
            android.content.pm.ResolveInfo().apply {
                activityInfo = android.content.pm.ActivityInfo().apply {
                    packageName = "com.android.settings"
                    name = "com.android.settings.network.PrivateDnsSettingsActivity"
                }
            },
        )
        val outcome = SettingsDeepLinks.open(context, DeepLinkTarget.PRIVATE_DNS)
        assertTrue("DNS settings must open: $outcome", outcome.launched)
        val started = Shadows.shadowOf(context as android.app.Application)
            .nextStartedActivity
        // The exact Private DNS activity is seeded, so the
        // resolver launches it by explicit component (action
        // null) — landing ON the Private DNS hostname screen,
        // which is the exactness contract. Accept the AOSP
        // action landing too (same screen on forks without
        // the explicit activity).
        assertTrue(
            "must land on the Private DNS entry screen, was $started",
            started?.component?.className ==
                "com.android.settings.network.PrivateDnsSettingsActivity" ||
                started?.action ==
                "android.settings.PRIVATE_DNS_SETTINGS",
        )
    }

    @Test
    fun dnsAutoSetPathRequiresShizukuGateway() {
        // DnsManager writes only through the privileged gateway
        // (SET_PRIVATE_DNS); without it the guided settings
        // path is the fallback (openPrivateDnsSettings).
        val manager = com.appcontrol.pro.v2.data.DnsManager(
            context,
            com.appcontrol.pro.v2.data.ShizukuPrivilegedGateway(context, com.appcontrol.pro.privileged.ShizukuManager(context)),
        )
        assertTrue(manager.options.isNotEmpty())
        val result = runBlocking {
            manager.applyOption(manager.options.first())
        }
        assertTrue(
            "without Shizuku the auto-set must fail honestly, " +
                "never fake success: $result",
            result !is com.appcontrol.pro.v2.domain.OpResult.Success,
        )
    }
}
