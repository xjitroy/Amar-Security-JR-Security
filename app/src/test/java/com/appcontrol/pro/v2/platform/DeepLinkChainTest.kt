package com.appcontrol.pro.v2.platform

import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ResolveInfo
import android.net.Uri
import android.provider.Settings
import com.appcontrol.pro.platform.NativeSettingsNavigator
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.DashboardViewModel
import com.appcontrol.pro.ui.v2.render.RenderFixtures
import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerSettingsTarget
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.data.DeepLinkCandidate
import com.appcontrol.pro.v2.data.DeepLinkTarget
import com.appcontrol.pro.v2.data.OemFamily
import com.appcontrol.pro.v2.data.ResolvedLanding
import com.appcontrol.pro.v2.data.SettingsDeepLinks
import com.appcontrol.pro.v2.data.Tier0Actions
import com.appcontrol.pro.v2.data.deepLinkCandidates
import com.appcontrol.pro.v2.data.pickCandidate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows

/**
 * Deep-link fallback-chain regression tests (v2.1.4 Worker C,
 * Jit 09:27 + audit §C/§G.5): every guided action lands on the
 * exact per-app settings page on any Android phone — standard
 * intent first where it is exact, OEM variants next, closest
 * exact page last, and NEVER generic Settings home. Shizuku
 * connected executes in one click; absent guides to Settings.
 */
@RunWith(RobolectricTestRunner::class)
class DeepLinkChainTest {

    private val context get() = RuntimeEnvironment.getApplication()
    private val shadowPm get() = Shadows.shadowOf(context.packageManager)
    private val shadowApp get() = Shadows.shadowOf(context)

    @Before
    fun setUp() {
        Dispatchers.setMain(StandardTestDispatcher())
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    // -- Pure chain invariants ------------------------------------------------

    @Test
    fun noChainEverResolvesToSettingsHome() {
        for (target in DeepLinkTarget.entries) {
            for (family in OemFamily.entries) {
                val chain = deepLinkCandidates(target, "com.vivo.gallery", family)
                assertTrue("$target/$family chain empty", chain.isNotEmpty())
                assertTrue(
                    "$target/$family chain contains Settings home: $chain",
                    chain.none { it.action == Settings.ACTION_SETTINGS },
                )
            }
        }
    }

    @Test
    fun perAppChainsEndAtAppInfoAndStartExact() {
        val perApp = listOf(
            DeepLinkTarget.APP_NOTIFICATIONS,
            DeepLinkTarget.APP_BG_DATA,
            DeepLinkTarget.APP_PERMISSIONS,
            DeepLinkTarget.APP_BATTERY,
        )
        for (target in perApp) {
            for (family in OemFamily.entries) {
                val chain = deepLinkCandidates(target, "com.vivo.gallery", family)
                assertEquals(
                    "$target/$family must degrade to App info last",
                    "app-info", chain.last().label,
                )
                assertTrue(
                    "$target/$family must start on an exact per-app page: ${chain.first()}",
                    chain.first().exactPerApp,
                )
                val appInfo = chain.last()
                assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, appInfo.action)
                assertEquals("package:com.vivo.gallery", appInfo.dataUri)
            }
        }
    }

    @Test
    fun standardIntentLeadsWhereItIsExact() {
        for (family in OemFamily.entries) {
            val perms = deepLinkCandidates(DeepLinkTarget.APP_PERMISSIONS, "com.example.app", family)
            assertEquals("android.intent.action.MANAGE_APP_PERMISSIONS", perms.first().action)
            assertEquals(
                "com.example.app",
                perms.first().extras["android.intent.extra.PACKAGE_NAME"],
            )
            val notifs = deepLinkCandidates(DeepLinkTarget.APP_NOTIFICATIONS, "com.example.app", family)
            assertEquals(Settings.ACTION_APP_NOTIFICATION_SETTINGS, notifs.first().action)
            assertEquals("com.example.app", notifs.first().extras[Settings.EXTRA_APP_PACKAGE])

            // Focused permission detail: the exact permission page
            // leads, then the per-app Permissions page, then App info.
            val detail = deepLinkCandidates(
                DeepLinkTarget.APP_PERMISSION_DETAIL,
                "com.example.app",
                family,
                permission = "android.permission.READ_SMS",
            )
            assertEquals("android.intent.action.MANAGE_APP_PERMISSIONS", detail.first().action)
            assertEquals(
                "android.permission.READ_SMS",
                detail.first().extras["android.intent.extra.PERMISSION_NAME"],
            )
            assertEquals(
                "com.example.app",
                detail.first().extras["android.intent.extra.PACKAGE_NAME"],
            )
            assertTrue(detail.first().exactPerApp)
            assertEquals(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS, detail.last().action,
            )
            assertTrue(detail.none { it.action == Settings.ACTION_SETTINGS })
        }
    }

    @Test
    fun specialAccessChainsAreExactThenList() {
        val overlay = deepLinkCandidates(DeepLinkTarget.SPECIAL_OVERLAY, "com.example.app", OemFamily.VIVO)
        assertEquals(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, overlay.first().action)
        assertEquals("package:com.example.app", overlay.first().dataUri)
        assertTrue(overlay.first().exactPerApp)
        assertEquals(2, overlay.size)

        val install = deepLinkCandidates(DeepLinkTarget.SPECIAL_INSTALL_UNKNOWN, "com.example.app", OemFamily.SAMSUNG)
        assertEquals(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, install.first().action)
        assertEquals("package:com.example.app", install.first().dataUri)

        assertEquals(
            Settings.ACTION_USAGE_ACCESS_SETTINGS,
            deepLinkCandidates(DeepLinkTarget.SPECIAL_USAGE_ACCESS, "", OemFamily.PIXEL).single().action,
        )
        assertEquals(
            Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS,
            deepLinkCandidates(DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS, "", OemFamily.OPPO).single().action,
        )
        assertEquals(
            Settings.ACTION_ACCESSIBILITY_SETTINGS,
            deepLinkCandidates(DeepLinkTarget.SPECIAL_ACCESSIBILITY, "", OemFamily.XIAOMI).single().action,
        )
    }

    @Test
    fun pickFallsThroughOemVariantsToClosestExactPage() {
        val pkg = "com.vivo.gallery"
        val chain = deepLinkCandidates(DeepLinkTarget.APP_BG_DATA, pkg, OemFamily.VIVO)
        fun landingFor(candidate: DeepLinkCandidate): ResolvedLanding =
            if (candidate.componentPackage != null) {
                ResolvedLanding(candidate.componentPackage, candidate.componentClass!!)
            } else {
                ResolvedLanding("com.android.settings", "com.android.settings.Fake")
            }

        // OEM exact page resolves -> it wins.
        val oemFirst = pickCandidate(chain) { landingFor(it) }
        assertEquals("oem-app-data-usage", oemFirst?.first?.label)
        assertTrue(oemFirst!!.first.exactPerApp)

        // OEM activities missing -> standard data-usage with package extras.
        val standard = pickCandidate(chain) { candidate ->
            if (candidate.componentPackage != null) null else landingFor(candidate)
        }
        assertEquals("standard-data-usage", standard?.first?.label)
        assertEquals(pkg, standard!!.first.extras[Settings.EXTRA_APP_PACKAGE])

        // Only App info resolves -> closest exact page, never home.
        val appInfo = pickCandidate(chain) { candidate ->
            if (candidate.label == "app-info") landingFor(candidate) else null
        }
        assertEquals("app-info", appInfo?.first?.label)
        assertFalse(appInfo!!.first.action == Settings.ACTION_SETTINGS)

        // Explicit component resolving elsewhere is not the asked page.
        val rewritten = pickCandidate(chain) { candidate ->
            when {
                candidate.componentPackage != null ->
                    ResolvedLanding("com.example.other", "com.example.other.Wrong")
                candidate.label == "standard-data-usage" -> landingFor(candidate)
                else -> null
            }
        }
        assertEquals("standard-data-usage", rewritten?.first?.label)

        // Nothing resolves -> no launch at all (never Settings home).
        assertNull(pickCandidate(chain) { null })
    }

    @Test
    fun batteryChainIsOemAware() {
        val xiaomi = deepLinkCandidates(DeepLinkTarget.APP_BATTERY, "com.example.app", OemFamily.XIAOMI)
        assertEquals("xiaomi-hold-detail", xiaomi.first().label)
        assertEquals("com.miui.powerkeeper", xiaomi.first().componentPackage)
        assertEquals("app-info", xiaomi.last().label)

        val pixel = deepLinkCandidates(DeepLinkTarget.APP_BATTERY, "com.example.app", OemFamily.PIXEL)
        assertEquals("aosp-advanced-power-usage-detail", pixel.first().label)
        assertEquals("package:com.example.app", pixel.first().dataUri)
    }

    // -- Android adapter (SettingsDeepLinks.open) -----------------------------

    private fun registerAction(action: String, data: Uri? = null) {
        val resolveInfo = ResolveInfo().apply {
            activityInfo = ActivityInfo().apply {
                packageName = "com.android.settings"
                name = "com.android.settings.FakeActivity"
            }
        }
        shadowPm.addResolveInfoForIntent(
            Intent(action).apply { data?.let { setData(it) } },
            resolveInfo,
        )
    }

    private fun registerComponent(pkg: String, cls: String) {
        shadowPm.addActivityIfNotPresent(ComponentName(pkg, cls))
    }

    private fun registerAppInfo(pkg: String) =
        registerAction(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))

    @Test
    fun openLandsOnExactBgDataPageThenDegradesNeverHome() {
        val pkg = "com.vivo.gallery"
        registerComponent(
            "com.android.settings",
            "com.android.settings.datausage.AppDataUsageActivity",
        )
        registerAppInfo(pkg)
        val outcome = SettingsDeepLinks.open(context, DeepLinkTarget.APP_BG_DATA, pkg)
        assertTrue(outcome.launched)
        assertTrue("bg-data landing must be exact per-app: $outcome", outcome.exactPerApp)
        val started = shadowApp.nextStartedActivity
        assertNotNull(started)
        assertEquals(
            "com.android.settings.datausage.AppDataUsageActivity",
            started.component?.className,
        )
    }

    @Test
    fun openDegradesToAppInfoWhenExactPagesMissing() {
        val pkg = "com.example.app"
        registerAppInfo(pkg)
        val outcome = SettingsDeepLinks.open(context, DeepLinkTarget.APP_PERMISSIONS, pkg)
        assertTrue(outcome.launched)
        assertEquals("app-info", outcome.candidateLabel)
        val started = shadowApp.nextStartedActivity
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, started.action)
        assertFalse(started.action == Settings.ACTION_SETTINGS)
    }

    @Test
    fun openFailsHonestlyWhenNothingResolves() {
        val outcome = SettingsDeepLinks.open(context, DeepLinkTarget.APP_PERMISSIONS, "com.example.app")
        assertFalse(outcome.launched)
        assertNull(shadowApp.nextStartedActivity)
    }

    // -- Tier0Actions builders -------------------------------------------------

    @Test
    fun tier0BuildersCarryExactTargets() {
        val perms = Tier0Actions.appPermissionsIntent("com.example.app")
        assertEquals("android.intent.action.MANAGE_APP_PERMISSIONS", perms.action)
        assertEquals("com.example.app", perms.getStringExtra("android.intent.extra.PACKAGE_NAME"))

        val focused = Tier0Actions.appPermissionIntent(
            "com.example.app", "android.permission.READ_SMS",
        )
        assertEquals(
            "android.permission.READ_SMS",
            focused.getStringExtra("android.intent.extra.PERMISSION_NAME"),
        )

        val data = Tier0Actions.dataSettingsIntent("com.example.app")
        assertEquals(Settings.ACTION_DATA_USAGE_SETTINGS, data.action)
        assertEquals("com.example.app", data.getStringExtra(Settings.EXTRA_APP_PACKAGE))

        val notif = Tier0Actions.notificationSettingsIntent("com.example.app")
        assertEquals(Settings.ACTION_APP_NOTIFICATION_SETTINGS, notif.action)
        assertEquals("com.example.app", notif.getStringExtra(Settings.EXTRA_APP_PACKAGE))
    }

    @Test
    fun batteryIntentsChainNeverHome() {
        val xiaomi = Tier0Actions.batterySettingsIntents("com.example.app", "App", "Xiaomi")
        assertEquals("com.miui.powerkeeper", xiaomi.first().component?.packageName)
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, xiaomi.last().action)
        assertTrue(xiaomi.none { it.action == Settings.ACTION_SETTINGS })

        val generic = Tier0Actions.batterySettingsIntents("com.example.app", "App", "Google")
        assertEquals("android.settings.VIEW_ADVANCED_POWER_USAGE_DETAIL", generic.first().action)
        assertEquals("package:com.example.app", generic.first().data.toString())
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, generic.last().action)
    }

    @Test
    fun openBatterySettingsFallsThroughToAppInfo() {
        registerAppInfo("com.example.app")
        assertTrue(Tier0Actions.openBatterySettings(context, "com.example.app", "App"))
        val started = shadowApp.nextStartedActivity
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, started.action)
        assertFalse(started.action == Settings.ACTION_SETTINGS)
    }

    @Test
    fun nativeNavigatorSpecialAccessIsExact() {
        // Resolver-backed (Worker M): register the exact pages
        // the chains resolve to on this (fake) device.
        registerAction(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:com.example.app"),
        )
        registerAction(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:com.example.app"),
        )
        registerAction(
            Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM,
            Uri.parse("package:com.example.app"),
        )
        registerAction(
            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
            Uri.parse("package:com.example.app"),
        )
        registerAppInfo("com.example.app")

        assertTrue(NativeSettingsNavigator.openSpecialAccess(context, "OVERLAY", "com.example.app"))
        var started = shadowApp.nextStartedActivity
        assertEquals(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, started.action)
        assertEquals("package:com.example.app", started.data.toString())

        assertTrue(
            NativeSettingsNavigator.openSpecialAccess(context, "UNKNOWN_SOURCES", "com.example.app"),
        )
        started = shadowApp.nextStartedActivity
        assertEquals(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, started.action)
        assertEquals("package:com.example.app", started.data.toString())

        assertTrue(
            NativeSettingsNavigator.openSpecialAccess(context, "EXACT_ALARMS", "com.example.app"),
        )
        started = shadowApp.nextStartedActivity
        assertEquals(Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM, started.action)
        assertEquals("package:com.example.app", started.data.toString())

        assertTrue(
            NativeSettingsNavigator.openSpecialAccess(context, "ALL_FILES", "com.example.app"),
        )
        started = shadowApp.nextStartedActivity
        assertEquals(
            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, started.action,
        )
        assertEquals("package:com.example.app", started.data.toString())

        assertTrue(NativeSettingsNavigator.openAppDetails(context, "com.example.app"))
        started = shadowApp.nextStartedActivity
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, started.action)
        assertFalse(started.action == Settings.ACTION_SETTINGS)
    }

    @Test
    fun nativeNavigatorPrivateDnsNeverHome() {
        // Only Network & internet resolves here: the guided
        // route lands there (closest exact fallback), copies
        // the hostname, and never opens Settings home.
        registerAction(Settings.ACTION_WIRELESS_SETTINGS)
        assertTrue(
            NativeSettingsNavigator.openPrivateDnsSettings(
                context, "dns.example.com",
            ),
        )
        val started = shadowApp.nextStartedActivity
        assertEquals(Settings.ACTION_WIRELESS_SETTINGS, started.action)
        assertFalse(started.action == Settings.ACTION_SETTINGS)
        val clipboard = context.getSystemService(
            android.content.ClipboardManager::class.java,
        )
        assertEquals(
            "dns.example.com",
            clipboard?.primaryClip?.getItemAt(0)?.text?.toString(),
        )
    }

    // -- ViewModel routing: guided vs one-click --------------------------------

    private fun newVm(): DashboardViewModel {
        // Robolectric recreates the Application per test method
        // while AppGraph (a process singleton) keeps the first
        // method's Application: its PackageManager shadow then
        // lacks this method's seeded ResolveInfos and started
        // activities land on the stale shadow. Rebind the graph
        // to this method's Application (a production process
        // never swaps Applications).
        val field = AppGraph::class.java.getDeclaredField("initialized")
        field.isAccessible = true
        field.setBoolean(AppGraph, false)
        AppGraph.init(context)
        return DashboardViewModel()
    }

    @Suppress("UNCHECKED_CAST")
    private fun seed(vm: DashboardViewModel, state: DashboardUiState) {
        val field = DashboardViewModel::class.java.getDeclaredField("_state")
        field.isAccessible = true
        (field.get(vm) as MutableStateFlow<DashboardUiState>).value = state
    }

    @Suppress("UNCHECKED_CAST")
    private fun setShizuku(status: ShizukuStatus) {
        val manager = AppGraph.shizukuManager
        val field = manager.javaClass.getDeclaredField("_status")
        field.isAccessible = true
        (field.get(manager) as MutableStateFlow<ShizukuStatus>).value = status
    }

    @Test
    fun guidedRemovePermissionDegradesToAppInfoNeverHome() {
        val vm = newVm()
        setShizuku(ShizukuStatus.NotRunning)
        val finding = RenderFixtures.finding(
            context, RenderFixtures.oemRevocableDanger(), shizukuConnected = false, fixable = true,
        )
        seed(vm, RenderFixtures.dashboardState(listOf(finding)))
        registerAppInfo(finding.packageName)
        vm.onDangerAction(finding, DangerAction.REMOVE_PERMISSION)
        val started = shadowApp.nextStartedActivity
        assertNotNull("guided path must open a settings page", started)
        assertEquals(
            "permissions page missing -> App info (Permissions entry inside)",
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS, started.action,
        )
        assertFalse(started.action == Settings.ACTION_SETTINGS)
    }

    @Test
    fun guidedRestrictDataLandsOnExactNetworkPage() {
        val vm = newVm()
        setShizuku(ShizukuStatus.NotRunning)
        val finding = RenderFixtures.finding(
            context, RenderFixtures.albumsDanger(), shizukuConnected = false,
        )
        seed(vm, RenderFixtures.dashboardState(listOf(finding)))
        registerComponent(
            "com.android.settings",
            "com.android.settings.datausage.AppDataUsageActivity",
        )
        registerAppInfo(finding.packageName)
        vm.onDangerAction(finding, DangerAction.RESTRICT_DATA)
        val started = shadowApp.nextStartedActivity
        assertNotNull(started)
        assertEquals(
            "Albums mitigation must land on the exact per-app network page",
            "com.android.settings.datausage.AppDataUsageActivity",
            started.component?.className,
        )
    }

    @Test
    fun openSettingsFailureIsHonestNeverHome() {
        val vm = newVm()
        setShizuku(ShizukuStatus.NotRunning)
        val finding = RenderFixtures.finding(
            context, RenderFixtures.oemRevocableDanger(), shizukuConnected = false, fixable = true,
        ).copy(settingsTarget = DangerSettingsTarget.APP_PERMISSIONS)
        seed(vm, RenderFixtures.dashboardState(listOf(finding)))
        vm.onDangerAction(finding, DangerAction.OPEN_SETTINGS)
        assertNull("nothing resolves -> no Settings home launch", shadowApp.nextStartedActivity)
        assertEquals(
            "Could not open system settings for this app.",
            vm.state.value.actionError,
        )
    }

    @Test
    fun shizukuConnectedExecutesWithoutSettingsTrip() {
        val vm = newVm()
        setShizuku(ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true))
        val finding = RenderFixtures.finding(
            context, RenderFixtures.oemRevocableDanger(), shizukuConnected = true, fixable = true,
        )
        seed(vm, RenderFixtures.dashboardState(listOf(finding), shizukuConnected = true))
        vm.onDangerAction(finding, DangerAction.REMOVE_PERMISSION)
        assertNull(
            "Shizuku one-click path must not open Settings",
            shadowApp.nextStartedActivity,
        )
        assertEquals(
            "acting state must show in the tap frame",
            finding.id, vm.state.value.actingDangerId,
        )
    }
}
