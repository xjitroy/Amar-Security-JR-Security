package com.appcontrol.pro

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.core.app.ActivityCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import com.appcontrol.pro.privileged.ShizukuLauncher
import com.appcontrol.pro.ui.screens.SplashOverlay
import com.appcontrol.pro.ui.v2.BatteryViewModel
import com.appcontrol.pro.ui.v2.BulkKind
import com.appcontrol.pro.ui.v2.BulkViewModel
import com.appcontrol.pro.ui.v2.DashboardViewModel
import com.appcontrol.pro.ui.v2.PermanentDeleteViewModel
import com.appcontrol.pro.ui.v2.SettingsViewModel
import com.appcontrol.pro.ui.v2.SmartRunViewModel
import com.appcontrol.pro.ui.v2.TrackingViewModel
import com.appcontrol.pro.ui.v2.components.NotificationPermissionRationaleDialog
import com.appcontrol.pro.ui.v2.screens.BackgroundBatteryScreen
import com.appcontrol.pro.ui.v2.screens.BackgroundDataScreen
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.screens.DnsScreen
import com.appcontrol.pro.ui.v2.screens.NetworkTrackingScreen
import com.appcontrol.pro.ui.v2.screens.NotificationControlScreen
import com.appcontrol.pro.ui.v2.screens.PermanentDeleteScreen
import com.appcontrol.pro.ui.v2.screens.SettingsScreen
import com.appcontrol.pro.ui.v2.screens.SmartRunScreen
import com.appcontrol.pro.ui.v2.state.V2Language
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale
import com.appcontrol.pro.ui.v2.theme.screenEnterTransition
import com.appcontrol.pro.ui.v2.theme.screenExitTransition
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.data.Tier0Actions
import com.appcontrol.pro.v2.platform.NotificationChannels
import com.appcontrol.pro.v2.platform.NotificationPermissionLogic
import com.appcontrol.pro.v2.platform.NotificationPermissionPrefs
import java.util.Locale
import kotlinx.coroutines.launch

private enum class V2Route {
    DASHBOARD, NOTIFICATIONS, BATTERY, DATA, DNS, TRACKING, GLOBAL_VPN, SMART_RUN,
    SETTINGS, PERMANENT_DELETE, THREAT_HISTORY, NON_THREAT, ISLAND_PANEL,
    ALL_THREATS, TRUSTED_APPS,
}

/** Live Monitoring Island panel deep-link request. */
data class IslandPanelRequest(
    val entryKey: String?,
    val pendingAction: String?,
    /** Destination key (feed / Review / Blocked card tap). */
    val destKey: String? = null,
)

class MainActivity : ComponentActivity() {

    private val settingsViewModel: SettingsViewModel by viewModels()

    /**
     * Route requested by a notification tap (Permanent Delete progress /
     * result notifications, Tracking notifications). Collected by
     * [V2Root], which navigates and clears it.
     */
    private val routeRequests =
        kotlinx.coroutines.flow.MutableStateFlow<String?>(null)

    /**
     * Danger id from a threat-notification tap ("Review Threat").
     * Collected by [V2Root], which opens the dashboard and selects the
     * danger's detail sheet.
     */
    private val dangerModeRequests =
        kotlinx.coroutines.flow.MutableStateFlow(false)

    private val dangerRequests =
        kotlinx.coroutines.flow.MutableStateFlow<String?>(null)

    /**
     * Live Monitoring Island panel request (island tap / View
     * details / Always-allow confirmation). Collected by [V2Root],
     * which opens the panel route and clears it.
     */
    private val panelRequests =
        kotlinx.coroutines.flow.MutableStateFlow<IslandPanelRequest?>(null)

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleSmartRunDeepLink(intent)
        handleRouteRequest(intent)
        handleDangerDeepLink(intent)
    }

    private fun handleRouteRequest(intent: Intent?) {
        if (intent?.action == com.appcontrol.pro.v2.engine.ScanService.ACTION_OPEN_PROGRESS) {
            routeRequests.value = ROUTE_SCAN_PROGRESS
            return
        }
        // Danger Mode island/notification tap (Jit, 9 Dec
        // 2026): open the dashboard progress sheet/report.
        if (intent?.getBooleanExtra(
                com.appcontrol.pro.v2.platform.LiveIsland.EXTRA_OPEN_DANGER_MODE,
                false,
            ) == true
        ) {
            intent.removeExtra(
                com.appcontrol.pro.v2.platform.LiveIsland.EXTRA_OPEN_DANGER_MODE,
            )
            dangerModeRequests.value = true
        }
        val requested = intent?.getStringExtra(EXTRA_OPEN_ROUTE)
        if (requested != null) {
            routeRequests.value = requested
            return
        }
        // #12: island shield tap opens the Threats list.
        if (intent?.getBooleanExtra(EXTRA_OPEN_THREATS, false) == true) {
            intent.removeExtra(EXTRA_OPEN_THREATS)
            routeRequests.value = ROUTE_THREATS
            return
        }
        // Unified-engine notifications (monitoring / Global VPN) open
        // the Network Intelligence screen.
        val screen = intent?.getStringExtra(
            com.appcontrol.pro.v2.vpnmode.VpnNavIntents.EXTRA_OPEN_SCREEN,
        )
        if (screen ==
            com.appcontrol.pro.v2.vpnmode.VpnNavIntents.SCREEN_NETWORK_TRACKING
        ) {
            routeRequests.value = ROUTE_TRACKING
        }
        // Live Monitoring Island panel (v2.1.4): island tap /
        // View details / Always-allow confirmation open the
        // expanded panel. Viewing never resolves a finding —
        // only a panel decision does (spec §6).
        intent?.getStringExtra(
            com.appcontrol.pro.v2.platform.LiveIsland.EXTRA_OPEN_PANEL,
        )?.let { panelTarget ->
            // Consume once (Jit, 9 Dec 2026): never replay a
            // panel open from a restored task intent.
            val pendingAction = intent.getStringExtra(
                com.appcontrol.pro.v2.platform.LiveIsland.EXTRA_PANEL_ACTION,
            )
            intent.removeExtra(
                com.appcontrol.pro.v2.platform.LiveIsland.EXTRA_OPEN_PANEL,
            )
            intent.removeExtra(
                com.appcontrol.pro.v2.platform.LiveIsland.EXTRA_PANEL_ACTION,
            )
            panelRequests.value = IslandPanelRequest(
                entryKey = panelTarget.takeIf {
                    it != com.appcontrol.pro.v2.platform.LiveIsland.PANEL_LATEST
                },
                pendingAction = pendingAction,
            )
        }
    }

    private fun handleDangerDeepLink(intent: Intent?) {
        val dangerId = intent?.getStringExtra(
            com.appcontrol.pro.v2.engine.ThreatDeepLink.EXTRA_DANGER_ID,
        ) ?: return
        // Consume exactly once (Jit, 9 Dec 2026): the extra
        // must not replay when Android restores this task's
        // original intent after process death — opening the
        // app must never auto-pop a threat sheet. Only a
        // fresh notification/island tap opens details.
        intent.removeExtra(
            com.appcontrol.pro.v2.engine.ThreatDeepLink.EXTRA_DANGER_ID,
        )
        dangerRequests.value = dangerId
    }

    /** Smart Run notification actions (Uninstall fully / Undo). */
    private fun handleSmartRunDeepLink(intent: Intent?) {
        if (intent?.hasExtra(
                com.appcontrol.pro.v2.platform.RemovalActions.EXTRA_SMART_RUN_ACTION,
            ) != true
        ) return
        kotlinx.coroutines.CoroutineScope(
            kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO,
        ).launch {
            runCatching {
                com.appcontrol.pro.v2.platform.RemovalActions.handleDeepLink(
                    intent,
                    com.appcontrol.pro.v2.engine.SmartRunScheduler.removalActions(this@MainActivity),
                ) { pkg -> AppGraph.inventory.labelOf(pkg) ?: pkg }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Full-screen edge-to-edge (v2.1.3): transparent system bars
        // on every API level (targetSdk 36 enforces this on Android
        // 15+; without the call, API 30–34 kept opaque bars while
        // 15+ drew content under them with no inset handling).
        // AmarV2Theme aligns bar icon contrast with the app theme;
        // GlassBackdrop insets all screen content.
        enableEdgeToEdge()
        com.appcontrol.pro.v2.platform.CrashCapture.install(this)
        AppGraph.init(this)
        // Offline DB check once per process start (v2.1.7): the
        // updater's own 24 h throttle makes repeat process
        // starts cheap, and a DB change never triggers a scan
        // (Jit, 19:20 IST).
        com.appcontrol.pro.v2.offline.OfflineDbUpdateScheduler
            .checkOnOpen(AppGraph.appContext)
        // One package-diff catch-up per process start (v2.1.7):
        // installs/updates/permission changes made while the
        // process was dead. The runtime receiver covers the
        // live case; there is no periodic poll.
        runCatching {
            com.appcontrol.pro.v2.engine.SmartRunScheduler
                .enqueueDiffCatchUpNow(AppGraph.appContext)
        }
        // Danger Mode checkpoint resume (Jit, 9 Dec 2026):
        // reopening the app reattaches to a killed run.
        com.appcontrol.pro.v2.platform.DangerModeRunController
            .resumeIfCheckpoint(this)
        handleSmartRunDeepLink(intent)
        // Deep links fire only on a fresh create (Jit, 9 Dec
        // 2026): a recreation restores the task's original
        // intent, and replaying it would auto-pop the threat
        // sheet / island panel on plain app open.
        if (savedInstanceState == null) {
            handleRouteRequest(intent)
            handleDangerDeepLink(intent)
        }
        val reattachingToScan = intent?.action ==
            com.appcontrol.pro.v2.engine.ScanService.ACTION_OPEN_PROGRESS ||
            com.appcontrol.pro.v2.engine.ScanCoordinator.isActive()
        setContent {
            val settings by settingsViewModel.state.collectAsStateWithLifecycle()
            // v2.1.4: only the three fields the theme/context
            // actually read are derived here — feed-source polling
            // and DB-state updates in SettingsUiState no longer
            // recompose the whole activity tree.
            val language by remember { derivedStateOf { settings.language } }
            val themeMode by remember { derivedStateOf { settings.themeMode } }
            val localizedContext = remember(language) {
                createLocalizedContext(this, language)
            }
            // In-flight scan re-entry should show the usable dashboard,
            // not replay an overlay that consumes the first tap.
            var showSplash by rememberSaveable { mutableStateOf(!reattachingToScan) }
            val lifecycleOwner = LocalLifecycleOwner.current
            DisposableEffect(lifecycleOwner) {
                val observer = LifecycleEventObserver { _, event ->
                    if (event == Lifecycle.Event.ON_RESUME) {
                        AppGraph.shizukuManager.refreshStatus()
                        // v2.1.7 (Jit, 9 Dec 2026): resume starts NO
                        // scan and NO database check. The old
                        // per-resume APP_OPEN request + DB check fed
                        // the repeat-scan loop and battery drain.
                        // Automatic full scans run only when due
                        // (VM-init due check + 12 h worker), and the
                        // DB check runs once per process start.
                    }
                }
                lifecycleOwner.lifecycle.addObserver(observer)
                onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
            }
            CompositionLocalProvider(LocalContext provides localizedContext) {
                AmarV2Theme(
                    mode = themeMode,
                ) {
                    Box(modifier = Modifier.fillMaxSize()) {
                        V2Root(
                            settingsViewModel = settingsViewModel,
                            hostActivity = this@MainActivity,
                            splashFinished = !showSplash,
                            routeRequests = routeRequests,
                            onRouteConsumed = { routeRequests.value = null },
                            dangerRequests = dangerRequests,
                            onDangerConsumed = { dangerRequests.value = null },
                            dangerModeRequests = dangerModeRequests,
                            onDangerModeConsumed = { dangerModeRequests.value = false },
                            onDangerRequested = { dangerRequests.value = it },
                            panelRequests = panelRequests,
                            onPanelConsumed = { panelRequests.value = null },
                            onPanelRequested = { entryKey ->
                                panelRequests.value = IslandPanelRequest(
                                    entryKey = entryKey,
                                    pendingAction = null,
                                )
                            },
                            onPanelForDestRequested = { destKey ->
                                panelRequests.value = IslandPanelRequest(
                                    entryKey = null,
                                    pendingAction = null,
                                    destKey = destKey,
                                )
                            },
                        )
                        if (showSplash) {
                            SplashOverlay(onFinished = { showSplash = false })
                        }
                    }
                }
            }
        }
    }

    private fun createLocalizedContext(base: Context, language: V2Language): Context {
        val locale = when (language) {
            V2Language.SYSTEM -> return base
            V2Language.ENGLISH -> Locale.ENGLISH
            V2Language.BENGALI -> Locale("bn")
        }
        val config = Configuration(base.resources.configuration)
        config.setLocale(locale)
        return base.createConfigurationContext(config)
    }

    companion object {
        /** Intent extra naming the v2 route a notification tap opens. */
        const val EXTRA_OPEN_ROUTE: String = "open_route"
        const val ROUTE_PERMANENT_DELETE: String = "permanent_delete"
        const val ROUTE_TRACKING: String = "tracking"
        const val ROUTE_SCAN_PROGRESS: String = "scan_progress"
        /** #12: island shield tap → Threats list. */
        const val EXTRA_OPEN_THREATS: String = "open_threats"
        const val ROUTE_THREATS: String = "threats"
        const val ROUTE_THREAT_HISTORY: String = "threat_history"
    }
}

@Composable
private fun V2Root(
    settingsViewModel: SettingsViewModel,
    /** Host activity: permission-rationale readings need a real Activity. */
    hostActivity: ComponentActivity,
    /** True once the splash overlay finished (gates the first-launch rationale). */
    splashFinished: Boolean,
    routeRequests: kotlinx.coroutines.flow.StateFlow<String?>,
    onRouteConsumed: () -> Unit,
    dangerRequests: kotlinx.coroutines.flow.StateFlow<String?>,
    onDangerConsumed: () -> Unit,
    dangerModeRequests: kotlinx.coroutines.flow.StateFlow<Boolean> =
        kotlinx.coroutines.flow.MutableStateFlow(false),
    onDangerModeConsumed: () -> Unit = {},
    onDangerRequested: (String) -> Unit,
    panelRequests: kotlinx.coroutines.flow.StateFlow<IslandPanelRequest?>,
    onPanelConsumed: () -> Unit,
    onPanelRequested: (String?) -> Unit,
    onPanelForDestRequested: (String) -> Unit = {},
) {
    val context = LocalContext.current
    var route by rememberSaveable { mutableStateOf(V2Route.DASHBOARD) }

    // Notification deep links: open the requested route (Permanent
    // Delete progress/result, Tracking), then clear the request.
    val requestedRoute by routeRequests.collectAsStateWithLifecycle()
    // #12: island shield tap → dashboard Threats, scrolled into view.
    var threatsRequestToken by rememberSaveable { mutableStateOf(0) }
    LaunchedEffect(requestedRoute) {
        when (requestedRoute) {
            MainActivity.ROUTE_SCAN_PROGRESS -> {
                route = V2Route.DASHBOARD
                onRouteConsumed()
            }
            MainActivity.ROUTE_PERMANENT_DELETE -> {
                route = V2Route.PERMANENT_DELETE
                onRouteConsumed()
            }
            MainActivity.ROUTE_TRACKING -> {
                route = V2Route.TRACKING
                onRouteConsumed()
            }
            MainActivity.ROUTE_THREAT_HISTORY -> {
                route = V2Route.THREAT_HISTORY
                onRouteConsumed()
            }
            MainActivity.ROUTE_THREATS -> {
                route = V2Route.DASHBOARD
                threatsRequestToken++
                onRouteConsumed()
            }
        }
    }

    // Live Monitoring Island panel requests (island tap / View
    // details / Always-allow confirmation): open the panel route
    // with the requested target, then clear the request.
    val requestedPanel by panelRequests.collectAsStateWithLifecycle()
    LaunchedEffect(requestedPanel) {
        val request = requestedPanel ?: return@LaunchedEffect
        if (request.destKey != null) {
            // Feed / Review / Blocked card tap: open the panel
            // for that destination (seeded from the dashboard
            // record when the live memory no longer holds it).
            com.appcontrol.pro.v2.platform.LiveIsland.openPanelForDest(
                context, request.destKey,
            )
        } else {
            com.appcontrol.pro.v2.platform.LiveIsland.openPanel(
                context,
                request.entryKey,
                request.pendingAction?.let { name ->
                    com.appcontrol.pro.v2.platform.LiveIslandAction.entries
                        .firstOrNull { it.name == name }
                },
            )
        }
        route = V2Route.ISLAND_PANEL
        onPanelConsumed()
    }

    val dashboardViewModel: DashboardViewModel = viewModel()

    // Danger Mode island/notification tap: dashboard +
    // progress sheet reopens (run state lives in the
    // controller, so this reattaches live).
    val dangerModeRequested by dangerModeRequests.collectAsStateWithLifecycle()
    LaunchedEffect(dangerModeRequested) {
        if (dangerModeRequested) {
            route = V2Route.DASHBOARD
            dashboardViewModel.onDangerModeViewProgress()
            onDangerModeConsumed()
        }
    }



    // v2.1.3: returning to the dashboard from a control screen
    // (bulk apply, battery mode change, non-threat removal) must
    // show fresh counts — ON_RESUME alone misses in-app back
    // navigation, leaving stale card numbers.
    LaunchedEffect(route) {
        if (route == V2Route.DASHBOARD) dashboardViewModel.onAppResumed()
    }

    // -----------------------------------------------------------------
    // POST_NOTIFICATIONS permission (v2.1.2, Finding 1). First launch:
    // brief rationale → system dialog. Denied: the dashboard guidance
    // card is the only re-ask path (system dialog while Android still
    // shows it, else the notification-settings deep link). The state
    // re-resolves on every resume via DashboardViewModel.onAppResumed,
    // so granting in Settings clears the card at once.
    // -----------------------------------------------------------------
    val dashboardUiState by dashboardViewModel.state.collectAsStateWithLifecycle()
    // v2.1.4: V2Root reads only these three dashboard fields;
    // deriving them keeps scan-progress emissions from
    // recomposing the root (and the AnimatedContent shell).
    val notifPermissionState by remember {
        derivedStateOf { dashboardUiState.notificationPermissionState }
    }
    val notifPermissionGranted by remember {
        derivedStateOf { dashboardUiState.notificationPermissionGranted }
    }
    val notifPermissionAsked by remember {
        derivedStateOf { dashboardUiState.notificationPermissionAsked }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ ->
        NotificationPermissionPrefs.markAsked(hostActivity)
        dashboardViewModel.refreshNotificationPermission()
    }

    /** Deep-link to Amar Security's own notification settings page. */
    fun openOwnNotificationSettings() {
        val opened = runCatching {
            context.startActivity(
                Tier0Actions.notificationSettingsIntent(hostActivity.packageName),
            )
        }.isSuccess
        if (!opened) {
            runCatching {
                context.startActivity(Tier0Actions.appDetailsIntent(hostActivity.packageName))
            }
        }
    }

    /** Channels first, then the system POST_NOTIFICATIONS dialog. */
    fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT < NotificationPermissionLogic.RUNTIME_PERMISSION_SDK) {
            openOwnNotificationSettings()
            return
        }
        NotificationChannels.ensureAll(hostActivity)
        NotificationPermissionPrefs.markAsked(hostActivity)
        notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    val notificationCardAction = NotificationPermissionLogic.cardAction(
        sdkInt = Build.VERSION.SDK_INT,
        permissionGranted = notifPermissionGranted,
        shouldShowRationale = ActivityCompat.shouldShowRequestPermissionRationale(
            hostActivity, Manifest.permission.POST_NOTIFICATIONS,
        ),
        hasAsked = notifPermissionAsked,
    )

    // First-launch rationale: only in NOT_ASKED, only after the splash,
    // only on the dashboard. Dismissing it marks "asked" so later
    // launches go straight to the guidance card (no nagging).
    var showNotificationRationale by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(splashFinished, route, notifPermissionState) {
        if (splashFinished && route == V2Route.DASHBOARD &&
            NotificationPermissionLogic.shouldShowFirstLaunchRationale(
                notifPermissionState,
            )
        ) {
            showNotificationRationale = true
        }
    }

    // Threat-notification deep link: open the dashboard and select the
    // danger's detail sheet (guidance + actions).
    val requestedDanger by dangerRequests.collectAsStateWithLifecycle()
    LaunchedEffect(requestedDanger) {
        val dangerId = requestedDanger ?: return@LaunchedEffect
        route = V2Route.DASHBOARD
        dashboardViewModel.selectDangerById(dangerId)
        onDangerConsumed()
    }

    // Deep-link fallback (v2.1.3): when a tapped danger resolves
    // nowhere (gone, no history record, rescan clean), land on
    // Threat History — never a blank dashboard.
    val deepLinkFallback by dashboardViewModel.deepLinkFallback.collectAsStateWithLifecycle()
    LaunchedEffect(deepLinkFallback) {
        if (deepLinkFallback == null) return@LaunchedEffect
        route = V2Route.THREAT_HISTORY
        dashboardViewModel.onDeepLinkFallbackConsumed()
    }

    val permanentDeleteViewModel: PermanentDeleteViewModel = viewModel()
    val notificationViewModel: BulkViewModel = viewModel(
        key = "bulk-notifications",
        factory = bulkFactory(BulkKind.NOTIFICATIONS),
    )
    val dataViewModel: BulkViewModel = viewModel(
        key = "bulk-data",
        factory = bulkFactory(BulkKind.BG_DATA),
    )
    val batteryViewModel: BatteryViewModel = viewModel()
    val trackingViewModel: TrackingViewModel = viewModel()
    val smartRunViewModel: SmartRunViewModel = viewModel()

    // v2.1.4 lazy loads: each control list loads on first
    // visibility instead of at app start (all screen ViewModels
    // are created at the root; eager init loads made cold start
    // and every resume pay for screens never opened).
    LaunchedEffect(route) {
        when (route) {
            V2Route.NOTIFICATIONS -> notificationViewModel.ensureLoaded()
            V2Route.DATA -> dataViewModel.ensureLoaded()
            V2Route.BATTERY -> batteryViewModel.ensureLoaded()
            V2Route.TRACKING, V2Route.GLOBAL_VPN -> trackingViewModel.ensureLoaded()
            V2Route.SMART_RUN -> smartRunViewModel.ensureLoaded()
            else -> Unit
        }
    }

    // Stale-state fix (v2.1.1): every return to the app re-resolves
    // permission/tier state so granted-permission cards disappear at
    // once instead of lingering (Jit's phone finding, 23:22 IST).
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                dashboardViewModel.onAppResumed()
                notificationViewModel.refreshOnResume()
                dataViewModel.refreshOnResume()
                batteryViewModel.refreshOnResume()
                smartRunViewModel.refreshOnResume()
                trackingViewModel.refreshMonitoringState()
                trackingViewModel.refreshGroups()
                trackingViewModel.refreshBypass()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // Pending Global VPN action awaiting the system VPN-consent
    // dialog (country select / suggestion accept / connect). On
    // consent OK it runs; the monitoring toggle keeps its own path.
    var pendingVpnAction by remember { mutableStateOf<(() -> Unit)?>(null) }

    val vpnConsentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            val action = pendingVpnAction
            pendingVpnAction = null
            if (action != null) action() else trackingViewModel.onToggle(enable = true)
        } else {
            pendingVpnAction = null
        }
        dashboardViewModel.refreshTier()
    }

    /** Run [action] now, or after the one-time VPN consent dialog. */
    fun withVpnConsent(action: () -> Unit) {
        val consent = trackingViewModel.prepareVpnConsentIntent()
        if (consent != null) {
            pendingVpnAction = action
            vpnConsentLauncher.launch(consent)
        } else {
            action()
        }
    }

    BackHandler(enabled = route != V2Route.DASHBOARD) {
        if (route == V2Route.ISLAND_PANEL) {
            com.appcontrol.pro.v2.platform.LiveIsland.closePanel()
            route = V2Route.TRACKING
        } else {
            route = V2Route.DASHBOARD
        }
    }

    // Screen transitions: fade-through with directional slide. Depth
    // decides direction — dashboard → feature slides forward, returning
    // to the dashboard slides in reverse. Reduced motion = instant.
    val motionScale = rememberMotionScale()
    fun routeDepth(target: V2Route): Int = if (target == V2Route.DASHBOARD) 0 else 1

    val onShizukuDownload: () -> Unit = { ShizukuLauncher.openPlayStore(context) }
    val onShizukuStart: () -> Unit = { ShizukuLauncher.openShizukuApp(context) }
    val onShizukuAuthorize: () -> Unit = { dashboardViewModel.requestShizukuPermission() }
    val onShizukuManage: () -> Unit = { ShizukuLauncher.openShizukuApp(context) }

    AnimatedContent(
        targetState = route,
        transitionSpec = {
            val forward = routeDepth(targetState) >= routeDepth(initialState)
            // v2.1.4: no SizeTransform — both routes fill the
            // screen, so animating size only forced relayout of
            // both screens per transition frame.
            screenEnterTransition(forward, motionScale) togetherWith
                screenExitTransition(forward, motionScale)
        },
        label = "v2RouteTransition",
    ) { targetRoute ->
    when (targetRoute) {
        V2Route.DASHBOARD -> {
            val state by dashboardViewModel.state.collectAsStateWithLifecycle()
            DashboardScreen(
                state = state,
                threatsRequestToken = threatsRequestToken,
                onRefreshFindings = dashboardViewModel::refreshFindingsFromStore,
                onSmartScan = dashboardViewModel::onSmartScan,
                onCancelScan = dashboardViewModel::onCancelScan,
                onStopTargetedCheck = dashboardViewModel::onStopTargetedCheck,
                onDangerAction = dashboardViewModel::onDangerAction,
                onDangerTap = dashboardViewModel::onDangerTap,
                onIgnoreDangerApp = dashboardViewModel::onIgnoreDangerApp,
                onDismissDangerDetail = dashboardViewModel::onDismissDangerDetail,
                onOpenNotifications = { route = V2Route.NOTIFICATIONS },
                onOpenBattery = { route = V2Route.BATTERY },
                onOpenData = { route = V2Route.DATA },
                onOpenTracking = { route = V2Route.TRACKING },
                onOpenDns = { route = V2Route.DNS },
                onOpenSmartRun = { route = V2Route.SMART_RUN },
                onOpenPermanentDelete = { route = V2Route.PERMANENT_DELETE },
                onOpenThreatHistory = { route = V2Route.THREAT_HISTORY },
                onMarkNonThreat = dashboardViewModel::onMarkNonThreat,
                onDismissDashboardActionError =
                    dashboardViewModel::onDismissDashboardActionError,
                onFixAll = dashboardViewModel::onFixAll,
                onCancelFixAll = dashboardViewModel::onCancelFixAll,
                onFixAllConfirm = dashboardViewModel::onFixAllConfirm,
                onFixAllDismissConfirm =
                    dashboardViewModel::onFixAllDismissConfirm,
                onDismissFixAllSummary =
                    dashboardViewModel::onDismissFixAllSummary,
                onOpenAllThreats = { route = V2Route.ALL_THREATS },
                onOpenTrustedApps = { route = V2Route.TRUSTED_APPS },
                onOpenGlobalVpn = { route = V2Route.GLOBAL_VPN },
                onOpenSettings = { route = V2Route.SETTINGS },
                onGrantUsageAccess = {
                    // Shared deep-link resolver (v2.1.4): resolve-
                    // checked chain, visible failure instead of a
                    // swallowed runCatching dead tap.
                    val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                        context,
                        com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_USAGE_ACCESS,
                    )
                    if (!outcome.launched) {
                        Toast.makeText(
                            context,
                            context.getString(R.string.v214_open_settings_failed),
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                },
                onGrantNotificationAccess = {
                    val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                        context,
                        com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS,
                    )
                    if (!outcome.launched) {
                        Toast.makeText(
                            context,
                            context.getString(R.string.v214_open_settings_failed),
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                },
                onEnableNotifications = { requestNotificationPermission() },
                onOpenNotificationSettings = { openOwnNotificationSettings() },
                notificationCanRequest =
                    notificationCardAction == NotificationPermissionLogic.CardAction.REQUEST_PERMISSION,
                onShizukuDownload = onShizukuDownload,
                onShizukuStart = onShizukuStart,
                onShizukuAuthorize = onShizukuAuthorize,
                onShizukuManage = onShizukuManage,
                onDangerModeStart = dashboardViewModel::onDangerModeTap,
                onDangerModeConfirm = dashboardViewModel::onDangerModeConfirm,
                onDangerModeCancelConfirmation =
                    dashboardViewModel::onDangerModeDismissConfirmation,
                onDangerModeCancelRun = dashboardViewModel::onDangerModeCancel,
                onDangerModeRunInBackground = dashboardViewModel::onDangerModeRunInBackground,
                onDangerModeViewProgress = dashboardViewModel::onDangerModeViewProgress,
                onDangerModeRestore = dashboardViewModel::onDangerModeRestoreTap,
                onDangerModeDismissReport = dashboardViewModel::onDangerModeDismissReport,
                onDangerModeDismissRestoreReport =
                    dashboardViewModel::onDangerModeDismissRestoreReport,
                onDangerModeDismissGuidance =
                    dashboardViewModel::onDangerModeDismissGuidance,
                onDangerModeDismissError = dashboardViewModel::onDangerModeDismissError,
                onDangerModeViewReport = dashboardViewModel::onDangerModeViewReport,
                onSafeListChoose = dashboardViewModel::onSafeListChooseTap,
                onSafeListAdd = dashboardViewModel::onSafeListAdd,
                onSafeListRemove = dashboardViewModel::onSafeListRemove,
                onSafeListQueryChange = dashboardViewModel::onSafeListQueryChange,
                onSafeListToggleSystemApps =
                    dashboardViewModel::onSafeListToggleSystemApps,
                onSafeListDismissPicker = dashboardViewModel::onSafeListDismissPicker,
                onSafeListDismissError = dashboardViewModel::onSafeListDismissError,
            )
        }

        V2Route.DNS -> {
            val state by dashboardViewModel.state.collectAsStateWithLifecycle()
            DnsScreen(
                state = state,
                onSelectDns = dashboardViewModel::onDnsSelect,
                onCopyHostname = { hostname -> copyToClipboard(context, hostname) },
                onOpenDnsSettings = { openPrivateDnsSettings(context) },
                onBack = { route = V2Route.DASHBOARD },
            )
        }

        V2Route.NOTIFICATIONS -> {
            val state by notificationViewModel.state.collectAsStateWithLifecycle()
            NotificationControlScreen(
                state = state,
                onBack = { route = V2Route.DASHBOARD },
                onQueryChange = notificationViewModel::onQueryChange,
                onShowSystemChange = notificationViewModel::onShowSystemChange,
                onRetry = notificationViewModel::load,
                onToggleApp = notificationViewModel::onToggle,
                onSelectAllVisible = notificationViewModel::onSelectAllVisible,
                onClearSelection = notificationViewModel::onClearSelection,
                onConfirmApply = notificationViewModel::onConfirmApply,
                onDismissResults = notificationViewModel::onBackToSelecting,
                onRestoreOne = notificationViewModel::onRestoreOne,
                onDirectionChange = notificationViewModel::onDirectionChange,
                onUndoOne = notificationViewModel::onUndoOne,
                onOpenAppSettings = { pkg ->
                    // Shared deep-link resolver (v2.1.4): exact per-app
                    // page with OEM fallbacks, never a silent dead tap.
                    val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                        context,
                        com.appcontrol.pro.v2.data.DeepLinkTarget.APP_NOTIFICATIONS,
                        pkg,
                    )
                    if (!outcome.launched) notificationViewModel.onDeepLinkFailed()
                },
                onToggleWalkthroughDone = notificationViewModel::onToggleWalkthroughDone,
                onDismissActionError = notificationViewModel::onDismissActionError,
                onShizukuDownload = onShizukuDownload,
                onShizukuStart = onShizukuStart,
                onShizukuAuthorize = onShizukuAuthorize,
            )
        }

        V2Route.DATA -> {
            val state by dataViewModel.state.collectAsStateWithLifecycle()
            BackgroundDataScreen(
                state = state,
                onBack = { route = V2Route.DASHBOARD },
                onQueryChange = dataViewModel::onQueryChange,
                onShowSystemChange = dataViewModel::onShowSystemChange,
                onRetry = dataViewModel::load,
                onToggleApp = dataViewModel::onToggle,
                onSelectAllVisible = dataViewModel::onSelectAllVisible,
                onClearSelection = dataViewModel::onClearSelection,
                onConfirmApply = dataViewModel::onConfirmApply,
                onDismissResults = dataViewModel::onBackToSelecting,
                onRestoreOne = dataViewModel::onRestoreOne,
                onDirectionChange = dataViewModel::onDirectionChange,
                onUndoOne = dataViewModel::onUndoOne,
                onOpenAppSettings = { pkg ->
                    // Shared deep-link resolver (v2.1.4): per-app Mobile
                    // data & Wi-Fi / Network management page with OEM
                    // fallbacks, never a silent dead tap.
                    val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                        context,
                        com.appcontrol.pro.v2.data.DeepLinkTarget.APP_BG_DATA,
                        pkg,
                    )
                    if (!outcome.launched) dataViewModel.onDeepLinkFailed()
                },
                onToggleWalkthroughDone = dataViewModel::onToggleWalkthroughDone,
                onDismissActionError = dataViewModel::onDismissActionError,
                onShizukuDownload = onShizukuDownload,
                onShizukuStart = onShizukuStart,
                onShizukuAuthorize = onShizukuAuthorize,
            )
        }

        V2Route.BATTERY -> {
            val state by batteryViewModel.state.collectAsStateWithLifecycle()
            BackgroundBatteryScreen(
                state = state,
                onBack = { route = V2Route.DASHBOARD },
                onQueryChange = batteryViewModel::onQueryChange,
                onFilterChange = batteryViewModel::onFilterChange,
                onShowSystemChange = batteryViewModel::onShowSystemChange,
                onRetry = batteryViewModel::load,
                onModeChange = batteryViewModel::onModeSelect,
                onOpenAppSettings = { pkg ->
                    // Shared deep-link resolver (v2.1.4, Worker E):
                    // closest exact battery page per OEM, App info
                    // last, never Settings home. The screen itself
                    // stays intent-free.
                    com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                        context,
                        com.appcontrol.pro.v2.data.DeepLinkTarget.APP_BATTERY,
                        pkg,
                    )
                },
                onShizukuDownload = onShizukuDownload,
                onShizukuStart = onShizukuStart,
                onShizukuAuthorize = onShizukuAuthorize,
            )
        }

        V2Route.TRACKING -> {
            val state by trackingViewModel.state.collectAsStateWithLifecycle()
            val egressState by trackingViewModel.egressState.collectAsStateWithLifecycle()
            val dashboardRows by trackingViewModel.dashboardRows.collectAsStateWithLifecycle()
            val dashboardStats by trackingViewModel.dashboardStats.collectAsStateWithLifecycle()
            NetworkTrackingScreen(
                state = state,
                egressState = egressState,
                dashboardRows = dashboardRows,
                dashboardStats = dashboardStats,
                onBack = { route = V2Route.DASHBOARD },
                onToggleTracking = { enable ->
                    if (enable) {
                        val consent = trackingViewModel.prepareConsentIntent()
                        if (consent != null) vpnConsentLauncher.launch(consent)
                        else trackingViewModel.onToggle(enable = true)
                    } else {
                        trackingViewModel.onToggle(enable = false)
                    }
                },
                onOpenGlobalVpn = { route = V2Route.GLOBAL_VPN },
                onAllowDestination = trackingViewModel::onAllowDestination,
                onBlockDestination = trackingViewModel::onBlockDestination,
                onClearDestinationDecision = trackingViewModel::onClearDestinationDecision,
                onToggleFlaggedCountry = trackingViewModel::onToggleFlaggedCountry,
                onSetCountryBlocked = trackingViewModel::onSetCountryBlocked,
                onRemoveAppCountryAllow = trackingViewModel::onRemoveAppCountryAllow,
                onOpenIslandPanel = onPanelRequested,
                onOpenIslandPanelForDest = onPanelForDestRequested,
                onClearData = { trackingViewModel.onClearData() },
                onThreatIslandToggle = trackingViewModel::onThreatIslandToggle,
                onIslandModeChange = trackingViewModel::onIslandModeChange,
                onShowFlagsChange = trackingViewModel::onShowFlagsChange,
                onAddressVisibilityChange = trackingViewModel::onAddressVisibilityChange,
                onUpdateSpeedChange = trackingViewModel::onUpdateSpeedChange,
                onHideAppNamesChange = trackingViewModel::onHideAppNamesChange,
                onHideOnLockScreenChange = trackingViewModel::onHideOnLockScreenChange,
                onShowStatusWordChange = trackingViewModel::onShowStatusWordChange,
                onShowBlockedCountChange = trackingViewModel::onShowBlockedCountChange,
                onIslandTemporarilyOffChange = trackingViewModel::onSetIslandTemporarilyOff,
                onOpenOverlayPermission = {
                    // "Display over other apps" grant page for this
                    // app — requested only when the custom island
                    // path is actually needed (spec §3). Shared
                    // resolver: per-app page first, list fallback,
                    // failure surfaced (Worker M).
                    val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                        context,
                        com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_OVERLAY,
                        context.packageName,
                    )
                    if (!outcome.launched) {
                        Toast.makeText(
                            context,
                            context.getString(R.string.v214_open_settings_failed),
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                },
                onOpenLiveUpdateSettings = {
                    // System per-app Live Updates switch (Android 16+):
                    // the island appears as soon as it is turned on.
                    // Shared resolver: promoted-notifications page
                    // first, per-app notifications fallback, failure
                    // surfaced (Worker M).
                    val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
                        context,
                        com.appcontrol.pro.v2.data.DeepLinkTarget.APP_PROMOTED_NOTIFICATIONS,
                        context.packageName,
                    )
                    if (!outcome.launched) {
                        Toast.makeText(
                            context,
                            context.getString(R.string.v214_open_settings_failed),
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                },
            )
        }

        V2Route.GLOBAL_VPN -> {
            val state by trackingViewModel.state.collectAsStateWithLifecycle()
            val egressState by trackingViewModel.egressState.collectAsStateWithLifecycle()
            LaunchedEffect(Unit) { trackingViewModel.refreshBypass() }
            com.appcontrol.pro.ui.v2.screens.GlobalVpnScreen(
                state = state,
                egressState = egressState,
                importedConfigs = trackingViewModel.importedConfigs(),
                onBack = { route = V2Route.DASHBOARD },
                onSelectDirect = trackingViewModel::onSelectDirect,
                onSelectCountry = { code ->
                    withVpnConsent { trackingViewModel.onSelectCountry(code) }
                },
                onAcceptSuggestion = { code ->
                    withVpnConsent { trackingViewModel.onAcceptSuggestion(code) }
                },
                onConnect = { withVpnConsent { trackingViewModel.onConnect() } },
                onStopVpn = trackingViewModel::onStopVpn,
                onRefreshPool = trackingViewModel::onRefreshPool,
                onSearchQuery = trackingViewModel::onSearchQuery,
                onImportConfig = trackingViewModel::onImportConfig,
                onRemoveImport = trackingViewModel::onRemoveImport,
                onToggleBypass = trackingViewModel::onToggleBypass,
                onOpenMonitoring = { route = V2Route.TRACKING },
            )
        }

        V2Route.ISLAND_PANEL -> {
            com.appcontrol.pro.ui.v2.screens.IslandPanelScreen(
                onBack = {
                    com.appcontrol.pro.v2.platform.LiveIsland.closePanel()
                    route = V2Route.TRACKING
                },
                onViewDetails = { dangerId ->
                    com.appcontrol.pro.v2.platform.LiveIsland.closePanel()
                    onDangerRequested(dangerId)
                },
                onOpenMonitoring = {
                    com.appcontrol.pro.v2.platform.LiveIsland.closePanel()
                    route = V2Route.TRACKING
                },
            )
        }

        // v2.1.7 (Jit): the old Non-threats list merged into
        // Trusted apps — the route lands on the same screen.
        V2Route.NON_THREAT -> {
            val dashboardState by dashboardViewModel.state.collectAsStateWithLifecycle()
            com.appcontrol.pro.ui.v2.screens.TrustedAppsScreen(
                entries = dashboardState.trustedApps,
                onBack = { route = V2Route.DASHBOARD },
                onRemoveTrusted = dashboardViewModel::onRemoveTrusted,
                onViewDetails = { pkg ->
                    dashboardViewModel.onTrustedViewDetails(pkg)
                    route = V2Route.DASHBOARD
                },
                onDisableApp = dashboardViewModel::onTrustedDisable,
                onUninstallApp = dashboardViewModel::onTrustedUninstall,
                disableablePackages = dashboardState.nonThreatDisableable,
                actingPackage = dashboardState.nonThreatActingPackage,
                actionError = dashboardState.nonThreatActionError,
                onDismissActionError = dashboardViewModel::onDismissNonThreatActionError,
            )
        }

        V2Route.ALL_THREATS -> {
            val dashboardState by dashboardViewModel.state.collectAsStateWithLifecycle()
            com.appcontrol.pro.ui.v2.screens.AllThreatsScreen(
                state = dashboardState,
                onBack = { route = V2Route.DASHBOARD },
                onDangerAction = dashboardViewModel::onDangerAction,
                onDangerTap = dashboardViewModel::onDangerTap,
                onIgnoreDangerApp = dashboardViewModel::onIgnoreDangerApp,
                onDismissDangerDetail = dashboardViewModel::onDismissDangerDetail,
                onMarkNonThreat = dashboardViewModel::onMarkNonThreat,
                onDismissDashboardActionError =
                    dashboardViewModel::onDismissDashboardActionError,
                onFixAll = dashboardViewModel::onFixAll,
                onFixAllConfirm = dashboardViewModel::onFixAllConfirm,
                onFixAllDismissConfirm =
                    dashboardViewModel::onFixAllDismissConfirm,
                onDismissFixAllSummary =
                    dashboardViewModel::onDismissFixAllSummary,
                onCancelFixAll = dashboardViewModel::onCancelFixAll,
            )
        }

        V2Route.TRUSTED_APPS -> {
            val dashboardState by dashboardViewModel.state.collectAsStateWithLifecycle()
            com.appcontrol.pro.ui.v2.screens.TrustedAppsScreen(
                entries = dashboardState.trustedApps,
                onBack = { route = V2Route.DASHBOARD },
                onRemoveTrusted = dashboardViewModel::onRemoveTrusted,
                onViewDetails = { pkg ->
                    dashboardViewModel.onTrustedViewDetails(pkg)
                    route = V2Route.DASHBOARD
                },
                onDisableApp = dashboardViewModel::onTrustedDisable,
                onUninstallApp = dashboardViewModel::onTrustedUninstall,
                disableablePackages = dashboardState.nonThreatDisableable,
                actingPackage = dashboardState.nonThreatActingPackage,
                actionError = dashboardState.nonThreatActionError,
                onDismissActionError = dashboardViewModel::onDismissNonThreatActionError,
            )
        }

        V2Route.THREAT_HISTORY -> {
            val dashboardState by dashboardViewModel.state.collectAsStateWithLifecycle()
            com.appcontrol.pro.ui.v2.screens.ThreatHistoryScreen(
                entries = dashboardState.threatHistory,
                onEntryTap = { entry ->
                    dashboardViewModel.onHistoryEntryTap(entry)
                    route = V2Route.DASHBOARD
                },
                onBack = { route = V2Route.DASHBOARD },
                onRevokeAllow = { entry ->
                    dashboardViewModel.onRevokeAllowedDestination(entry)
                },
                weeklyBlocked = dashboardState.weeklyBlocked,
                weeklyReviews = dashboardState.weeklyReviews,
                weeklyMalware = dashboardState.weeklyMalware,
            )
        }

        V2Route.SMART_RUN -> {
            val state by smartRunViewModel.state.collectAsStateWithLifecycle()
            SmartRunScreen(
                state = state,
                onBack = { route = V2Route.DASHBOARD },
                onIntervalChange = smartRunViewModel::onIntervalChange,
                onCustomTimeChange = smartRunViewModel::onCustomTimeChange,
                onNotifyOnDangerChange = smartRunViewModel::onNotifyToggle,
                onAutoRemovalChange = smartRunViewModel::onAutoRemovalToggle,
                onScanOnNewAppChange = smartRunViewModel::onScanOnNewAppToggle,
                onRestorePackage = smartRunViewModel::onRestorePackage,
                onRunNow = smartRunViewModel::onRunNow,
                    onStopScan = smartRunViewModel::onStopScan,
            )
        }

        V2Route.PERMANENT_DELETE -> {
            val state by permanentDeleteViewModel.state.collectAsStateWithLifecycle()
            PermanentDeleteScreen(
                state = state,
                onBack = { route = V2Route.DASHBOARD },
                onModeSelect = permanentDeleteViewModel::onModeSelect,
                onStartTap = permanentDeleteViewModel::onStartTap,
                onDismissConfirm = permanentDeleteViewModel::onDismissConfirm,
                onConfirmStart = permanentDeleteViewModel::onConfirmStart,
                onCancelWipe = permanentDeleteViewModel::onCancelWipe,
                onDismissReport = permanentDeleteViewModel::onDismissReport,
            )
        }

        V2Route.SETTINGS -> {
            val state by settingsViewModel.state.collectAsStateWithLifecycle()
            LaunchedEffect(Unit) { settingsViewModel.loadBehaviorSettings() }
            SettingsScreen(
                state = state,
                onBack = { route = V2Route.DASHBOARD },
                onLanguageChange = settingsViewModel::onLanguageChange,
                onThemeModeChange = settingsViewModel::onThemeModeChange,
                onSensitivityChange = settingsViewModel::onSensitivityChange,
                onRefreshFeeds = settingsViewModel::onRefreshFeeds,
                onIslandAlertsChange = settingsViewModel::onIslandAlertsChange,
                onMalwareSoundChange = settingsViewModel::onMalwareSoundChange,
                onMalwareVibrationChange = settingsViewModel::onMalwareVibrationChange,
                onScanIntervalChange = settingsViewModel::onScanIntervalChange,
                onUnignoreApp = settingsViewModel::onUnignoreApp,
            )
        }
    }
    }

    // First-launch notification rationale (v2.1.2): explanation first,
    // then the system dialog. "Not now" marks asked → guidance card.
    if (showNotificationRationale) {
        NotificationPermissionRationaleDialog(
            onContinue = {
                showNotificationRationale = false
                requestNotificationPermission()
            },
            onNotNow = {
                showNotificationRationale = false
                NotificationPermissionPrefs.markAsked(hostActivity)
                dashboardViewModel.refreshNotificationPermission()
            },
        )
    }
}

private fun bulkFactory(kind: BulkKind): ViewModelProvider.Factory =
    object : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = BulkViewModel(kind) as T
    }

private fun copyToClipboard(context: Context, text: String) {
    val clipboard = context.getSystemService(ClipboardManager::class.java)
    clipboard?.setPrimaryClip(ClipData.newPlainText("Private DNS hostname", text))
    Toast.makeText(
        context,
        context.getString(R.string.v214g_hostname_copied),
        Toast.LENGTH_SHORT,
    ).show()
}

private fun openPrivateDnsSettings(context: Context) {
    // Shared deep-link resolver (v2.1.4): Private DNS page first,
    // Network & internet as the closest exact fallback, Settings
    // home never; total failure is surfaced, not swallowed.
    val outcome = com.appcontrol.pro.v2.data.SettingsDeepLinks.open(
        context,
        com.appcontrol.pro.v2.data.DeepLinkTarget.PRIVATE_DNS,
    )
    if (!outcome.launched) {
        Toast.makeText(
            context,
            context.getString(R.string.v214_open_settings_failed),
            Toast.LENGTH_SHORT,
        ).show()
    }
}
