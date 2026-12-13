package com.appcontrol.pro.network

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.graphics.Color
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.appcontrol.pro.MainActivity
import com.appcontrol.pro.R
import com.appcontrol.pro.jni.NativeBridge
import com.appcontrol.pro.v2.vpnmode.AndroidServerProber
import com.appcontrol.pro.v2.vpnmode.DesiredEgress
import com.appcontrol.pro.v2.vpnmode.EgressRunner
import com.appcontrol.pro.v2.vpnmode.EgressSelection
import com.appcontrol.pro.v2.vpnmode.FirewallPolicyProvider
import com.appcontrol.pro.v2.vpnmode.OpenVpnTunnelConnector
import com.appcontrol.pro.v2.vpnmode.PoolRepository
import com.appcontrol.pro.v2.vpnmode.RoutingTunnelConnector
import com.appcontrol.pro.v2.vpnmode.ServerQualityStore
import com.appcontrol.pro.v2.vpnmode.SocksIpVerifier
import com.appcontrol.pro.v2.vpnmode.VpnGeoIp
import com.appcontrol.pro.v2.vpnmode.VpnNavIntents
import com.appcontrol.pro.v2.vpnmode.VpnNotificationMapper
import com.appcontrol.pro.v2.vpnmode.VpnNotificationStrings
import com.appcontrol.pro.v2.vpnmode.VpnSecurityEvents
import com.appcontrol.pro.v2.vpnmode.VpnServer
import com.appcontrol.pro.v2.vpnmode.VpnSessionState
import com.appcontrol.pro.v2.vpnmode.WaitingReason
import com.appcontrol.pro.v2.vpnmode.WireGuardTunnelConnector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.util.concurrent.Executors

/**
 * Unified Security Engine service (v2.1). ONE VpnService pipeline:
 *
 *   routed app traffic → Rust `acp-net` inspection (app detection,
 *   GeoIP, threat analysis, destination firewall) → egress
 *
 * Egress is either local (Network Monitoring: exits on the phone's
 * own connection, IP unchanged) or the Global VPN tunnel (inspected
 * flows leave through the tunnel's SOCKS5 proxy — see
 * [EgressRunner]). Inspection runs in both cases; there is no mode
 * switch that turns monitoring off. `protectSocket` /
 * `lookupConnectionOwnerUid` are the Rust JNI callbacks (signatures
 * must stay exact). Metadata only: traffic is forwarded on-device,
 * never decrypted or stored.
 *
 * Screenshot-06 behaviors: Foreground Service keeps monitoring alive
 * screen-off / in other apps; notification "Stop monitoring" follows
 * the in-app toggle (pauses tracking; an active Global VPN tunnel
 * keeps running — v2.1.2), while a full service stop flips
 * controller state Off via [Listener.onStopped]; the notification
 * opens the Network Intelligence page. Local Monitoring may restart
 * after boot with prior consent; Global VPN never restores a previous
 * boot's tunnel. Malware scans do not need this service.
 *
 * The country-locked Global VPN retry loop lives here (service-owned
 * [EgressRunner]) so it survives screen-off and UI teardown. The
 * persistent notification mirrors live egress state and offers
 * Stop VPN (egress → monitoring-only) plus Stop monitoring.
 */
class LocalVpnService : VpnService() {

    /** Lifecycle events for TrackingController. Callbacks run on the main thread. */
    interface Listener {
        fun onEstablished()
        fun onRevoked()
        fun onEstablishFailed(message: String)

        /**
         * The VPN stopped (notification Stop, service destroy, or a stop
         * requested through TrackingController). Fired exactly once per
         * start. TrackingController must move its state to Off (after a
         * final drain) so the UI never shows "Tracking ON" for a dead VPN
         * — the screenshot-06 desync fixed in v2.1.
         */
        fun onStopped()
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private val stopExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "acp-vpn-stop").apply { isDaemon = true }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Guards [Listener.onStopped] so it fires exactly once per start. */
    @Volatile
    private var stoppedNotified: Boolean = false

    @Volatile
    private var engineEstablished: Boolean = false

    /** Threats blocked this session (persistent-notification line). */
    @Volatile
    private var lastThreatCount: Int = 0

    /**
     * When the current monitoring session started (notification
     * settle clock, Jit 9 Dec 2026): the verbose detail block
     * collapses to the compact live line ~60 s after this.
     */
    @Volatile
    private var monitoringStartedAtMs: Long = 0L

    private var egressRunner: EgressRunner? = null
    // Accessed on the service's main thread, including after preparation I/O.
    private var egressStartJob: Job? = null
    private var egressObserverJob: Job? = null
    private var preparingCountry: String? = null
    private val catalogLock = Any()
    private var catalogJob: Deferred<List<VpnServer>>? = null
    private var lastCatalogStartMs: Long? = null
    private var pool: PoolRepository? = null

    init {
        // Live Monitoring Island fallback (v2.1.4): re-render the
        // persistent notification whenever the island state changes
        // so its live line + Allow/Review actions stay current.
        scope.launch {
            com.appcontrol.pro.v2.platform.LiveIsland.render.collect {
                updateNotification()
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                clearDesiredEgress()
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_STOP_MONITORING -> {
                // Same behavior as the in-app monitoring toggle off
                // (v2.1.2): pause tracking; an active Global VPN
                // tunnel keeps running with its inbuilt protections.
                val handled = runCatching {
                    com.appcontrol.pro.v2.AppGraph.tracking
                        .setMonitoringEnabled(false)
                    true
                }.getOrDefault(false)
                if (!handled) {
                    com.appcontrol.pro.v2.platform.MonitoringSettings
                        .setEnabled(this, false)
                    if (_egressState.value is VpnSessionState.Idle) {
                        stopVpn()
                        return START_NOT_STICKY
                    }
                    updateNotification()
                }
                return START_STICKY
            }
            ACTION_STOP_VPN, ACTION_EGRESS_DIRECT -> {
                stopEgress()
                updateNotification()
                return START_STICKY
            }
            ACTION_REFRESH_NOTIFICATION -> {
                lastThreatCount = intent.getIntExtra(EXTRA_THREAT_COUNT, lastThreatCount)
                updateNotification()
                return START_STICKY
            }
            ACTION_RESTART_TUN -> {
                restartTun()
                return START_STICKY
            }
            ACTION_SET_EGRESS -> {
                val country = intent.getStringExtra(EXTRA_COUNTRY)?.uppercase()
                if (country != null && country.length == 2) {
                    DesiredEgress.save(this, EgressSelection.Country(country), active = true)
                    if (engineEstablished) {
                        startEgress(country)
                        return START_STICKY
                    }
                }
            }
        }
        stoppedNotified = false
        startForegroundWithNotification()
        startTunAndEngine()
        return START_STICKY
    }

    override fun onDestroy() {
        egressObserverJob?.cancel()
        stopVpn()
        super.onDestroy()
    }

    override fun onRevoke() {
        // Another VPN (possibly always-on) took over, or consent was
        // withdrawn. Report honestly; TrackingController owns the message.
        listener?.onRevoked()
        clearDesiredEgress()
        stopVpn()
        super.onRevoke()
    }

    private fun startTunAndEngine() {
        if (tunInterface != null) {
            listener?.onEstablished()
            resumeDesiredEgress()
            return
        }
        val cm = getSystemService(ConnectivityManager::class.java)
        val underlying: Network? = cm?.activeNetwork
        val linkProps: LinkProperties? = underlying?.let { cm.getLinkProperties(it) }
        val hasIpv6 = linkProps?.let { props ->
            val hasGlobalV6Address = props.linkAddresses.any { la ->
                val addr = la.address
                addr is Inet6Address && !addr.isLinkLocalAddress && !addr.isLoopbackAddress
            }
            // RouteInfo.getDestination() exists only on API 33+; link
            // addresses alone are a sufficient signal below that.
            val hasV6DefaultRoute = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                props.routes.any { route ->
                    route.destination?.address is Inet6Address &&
                        route.destination.prefixLength == 0
                }
            hasGlobalV6Address || hasV6DefaultRoute
        } ?: false

        val builder = Builder()
            .setSession("Amar Security Network Tracking")
            .setMtu(1500)
            .setBlocking(false)
            .addAddress("10.120.0.1", 32)
            .addRoute("0.0.0.0", 0)

        if (hasIpv6) {
            builder.addAddress("fd00:120::1", 128)
            builder.addRoute("::", 0)
        }

        // DNS: mirror the underlying network's resolvers so name
        // resolution behaves exactly as it would without tracking.
        val dnsServers = linkProps?.dnsServers.orEmpty()
        if (dnsServers.isNotEmpty()) {
            dnsServers.forEach { runCatching { builder.addDnsServer(it) } }
        } else {
            builder.addDnsServer("1.1.1.1")
            builder.addDnsServer("8.8.8.8")
            if (hasIpv6) builder.addDnsServer("2606:4700:4700::1111")
        }

        // Amar's own traffic (feed/database updates) bypasses the TUN.
        // Tunnel control traffic is protected socket-by-socket instead.
        runCatching { builder.addDisallowedApplication(packageName) }
        // Per-app Global VPN bypass (split tunnel, v2.1.1): user-confirmed
        // banking/finance apps skip the tunnel so they keep working.
        // Android design: bypassed apps also exit traffic inspection —
        // stated plainly in the Global VPN screen.
        for (bypassed in com.appcontrol.pro.v2.vpnmode.BypassStore.get(this).bypassed.value) {
            if (bypassed == packageName) continue
            runCatching { builder.addDisallowedApplication(bypassed) }
        }
        runCatching { underlying?.let { builder.setUnderlyingNetworks(arrayOf(it)) } }

        val pfd = builder.establish() ?: run {
            listener?.onEstablishFailed(getString(R.string.v2_tracking_error_refused))
            stopSelf()
            return
        }
        tunInterface = pfd
        val rawFd = pfd.detachFd()
        runCatching { pfd.close() }
        val result = runCatching { NativeBridge.nativeStartVpnEngine(rawFd, this) }
        if (result.isFailure) {
            com.appcontrol.pro.v2.platform.DiagnosticsLog.record(
                this,
                "vpn_start",
                result.exceptionOrNull()?.message ?: "VPN engine start failed",
            )
            android.util.Log.w(
                "LocalVpnService", "VPN engine start failed",
                result.exceptionOrNull(),
            )
            listener?.onEstablishFailed(
                getString(R.string.v2_tracking_error_engine),
            )
            stopVpn()
            return
        }
        engineEstablished = true
        isRunning = true
        installWrongCountrySink()
        // Push the destination firewall policy into the fresh engine.
        scope.launch { runCatching { FirewallPolicyProvider(this@LocalVpnService).pushPolicy() } }
        listener?.onEstablished()
        resumeDesiredEgress()
        updateNotification()
    }

    // -- Global VPN egress ---------------------------------------------------

    private fun resumeDesiredEgress() {
        val country = DesiredEgress.activeCountry(this) ?: return
        if (egressRunner?.isRunning == true && egressRunner?.currentCountry == country) return
        startEgress(country)
    }

    private fun startEgress(country: String) {
        if (egressStartJob?.isActive == true && preparingCountry == country) return
        if (egressRunner?.isRunning == true && egressRunner?.currentCountry == country) return
        cancelPendingEgressStart()
        val runner = ensureRunner()
        if (runner.currentCountry != null) runner.stop()
        preparingCountry = country
        _egressState.value = VpnSessionState.Connecting(
            countryCode = country,
            countryName = PoolRepository.countryNameEn(country),
            serverHost = "",
            attempt = 0,
            total = 0,
            round = 0,
        )
        updateNotification()
        egressStartJob = scope.launch(Dispatchers.Main) {
            val initial = withContext(Dispatchers.IO) {
                // Try cached candidates first. An empty cache is refreshed
                // and bounded by the failover engine.
                runCatching {
                    VpnGeoIp.ensureInit(this@LocalVpnService)
                    ensurePool().loadCachedForEngine()
                }.getOrDefault(emptyList())
            }
            // Both this check and Stop run on the main thread. A late result
            // cannot reconnect a stopped tunnel or override a newer country.
            if (engineEstablished && DesiredEgress.activeCountry(this@LocalVpnService) == country) {
                runner.start(country, initial)
            }
        }
    }

    private fun cancelPendingEgressStart() {
        egressStartJob?.cancel()
        egressStartJob = null
        preparingCountry = null
    }

    private fun stopEgress() {
        cancelPendingEgressStart()
        cancelCatalogRefresh()
        clearDesiredEgress()
        egressRunner?.stop()
        _egressState.value = VpnSessionState.Idle
    }

    private fun clearDesiredEgress() {
        val selected = DesiredEgress.selectedCountry(this)
            ?.let { EgressSelection.Country(it) } ?: EgressSelection.Direct
        DesiredEgress.save(this, selected, active = false)
    }

    @Synchronized
    private fun ensurePool(): PoolRepository =
        pool ?: PoolRepository(this).also { pool = it }

    private suspend fun refreshEgressCatalog(force: Boolean): List<VpnServer> {
        val job = synchronized(catalogLock) {
            val now = SystemClock.elapsedRealtime()
            catalogJob?.takeIf { !it.isCompleted } ?: if (
                lastCatalogStartMs?.let { now - it < CATALOG_MIN_INTERVAL_MS } == true
            ) {
                null
            } else {
                lastCatalogStartMs = now
                // Service-owned and deduplicated: a short wait by the connection
                // loop does not abort an in-progress provider/mirror refresh.
                scope.async {
                    withTimeoutOrNull(CATALOG_TOTAL_TIMEOUT_MS) {
                        ensurePool().refreshForEngine(force)
                    }.orEmpty()
                }.also { catalogJob = it }
            }
        }
        val result = job?.let { withTimeoutOrNull(CATALOG_WAIT_MS) { it.await() } }
        return result?.takeIf { it.isNotEmpty() } ?: ensurePool().loadCachedForEngine()
    }

    private fun cancelCatalogRefresh() {
        synchronized(catalogLock) {
            catalogJob?.cancel()
            catalogJob = null
            lastCatalogStartMs = null
        }
    }

    private fun ensureRunner(): EgressRunner {
        egressRunner?.let { return it }
        val verifier = SocksIpVerifier(geoCountryOf = { ip -> VpnGeoIp.countryOf(ip) })
        val connector = RoutingTunnelConnector(
            openVpn = OpenVpnTunnelConnector(scope, protectSocket = { fd -> protect(fd) }),
            wireGuard = WireGuardTunnelConnector(protectSocket = { fd -> protect(fd) }),
        )
        val runner = EgressRunner(
            connector = connector,
            ipVerifier = verifier,
            quality = ServerQualityStore(this),
            prober = AndroidServerProber(
                protectDatagram = { socket -> protect(socket) },
                protectSocket = { socket -> protect(socket) },
            ),
            scope = scope,
            baselineProvider = { verifier.observeDirect() },
            refreshServers = ::refreshEgressCatalog,
            countryNameOf = { code -> PoolRepository.countryNameEn(code) },
        )
        egressRunner = runner
        egressObserverJob = scope.launch(Dispatchers.Main) {
            runner.state.collect { session ->
                if (session is VpnSessionState.Idle && egressStartJob?.isActive == true) return@collect
                _egressState.value = session
                updateNotification()
            }
        }
        return runner
    }

    /**
     * Wrong-country SECURITY ALERT fallback sink: posts a high-priority
     * notification directly until the coordinator wires
     * [VpnSecurityEvents.sink] to the tiered DangerNotifier.
     */
    private fun installWrongCountrySink() {
        if (VpnSecurityEvents.sink != null) return
        val appContext = applicationContext
        VpnSecurityEvents.sink = VpnSecurityEvents.WrongCountrySink { _, selectedName, detected, ip, server ->
            runCatching {
                ensureChannels(appContext)
                val nm = appContext.getSystemService(NotificationManager::class.java)
                    ?: return@runCatching
                val detectedName = detected?.let { PoolRepository.countryNameEn(it) }
                    ?: appContext.getString(R.string.vpnmode_wrong_country_unknown)
                val openIntent = PendingIntent.getActivity(
                    appContext,
                    7,
                    Intent(appContext, MainActivity::class.java)
                        .putExtra(VpnNavIntents.EXTRA_OPEN_SCREEN, VpnNavIntents.SCREEN_NETWORK_TRACKING)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val text = appContext.getString(
                    R.string.vpnmode_wrong_country_text,
                    selectedName,
                    detectedName,
                    ip ?: "",
                    server,
                    selectedName,
                )
                val notif = NotificationCompat.Builder(appContext, SECURITY_CHANNEL_ID)
                    .setSmallIcon(R.mipmap.ic_launcher)
                    .setContentTitle(appContext.getString(R.string.vpnmode_wrong_country_title))
                    .setContentText(text)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setCategory(NotificationCompat.CATEGORY_ALARM)
                    .setColor(Color.rgb(0xE6, 0x51, 0x00))
                    .setAutoCancel(true)
                    .setContentIntent(openIntent)
                    .build()
                nm.notify(SECURITY_NOTIF_ID, notif)
            }
        }
    }

    /**
     * Rebuilds the TUN + engine in place (bypass-list change). The
     * egress country lock survives via DesiredEgress; the tunnel
     * reconnects to the same locked country.
     */
    private fun restartTun() {
        if (!engineEstablished && tunInterface == null) return
        cancelPendingEgressStart()
        // A rebuilt native router must re-establish and verify its tunnel,
        // rather than continuing to report a prior router as connected.
        egressRunner?.stop()
        _egressState.value = VpnSessionState.Idle
        val pfd = tunInterface
        tunInterface = null
        engineEstablished = false
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            runCatching { NativeBridge.nativeStopVpnEngine() }
            runCatching { pfd?.close() }
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                startTunAndEngine()
            }
        }
    }

    // -- Lifecycle -----------------------------------------------------------

    private fun stopVpn() {
        cancelPendingEgressStart()
        cancelCatalogRefresh()
        runCatching { egressRunner?.stop() }
        // Live island cancels with the service (v2.1.4).
        runCatching { com.appcontrol.pro.v2.platform.LiveIsland.onServiceStopped(this) }
        _egressState.value = VpnSessionState.Idle
        engineEstablished = false
        monitoringStartedAtMs = 0L
        isRunning = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        val pfd = tunInterface
        tunInterface = null
        // Engine stop joins the TUN thread; keep it off the main thread.
        stopExecutor.execute {
            runCatching { NativeBridge.nativeStopVpnEngine() }
            runCatching { pfd?.close() }
        }
        // Notify the controller synchronously (notification Stop must flip
        // UI state to Off immediately; the controller runs its final drain
        // async against the surviving Rust handle).
        if (!stoppedNotified) {
            stoppedNotified = true
            runCatching { listener?.onStopped() }
        }
        stopSelf()
    }

    @Suppress("unused") // Invoked from Rust via JNI
    fun protectSocket(fd: Int): Boolean = protect(fd)

    @Suppress("unused") // Invoked from Rust via JNI
    fun lookupConnectionOwnerUid(
        protocol: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        val cm = getSystemService(ConnectivityManager::class.java) ?: return -1
        return runCatching {
            val uid = cm.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(srcIp, srcPort),
                InetSocketAddress(dstIp, dstPort),
            )
            if (uid == android.os.Process.INVALID_UID) -1 else uid
        }.getOrDefault(-1)
    }

    // -- Notification --------------------------------------------------------

    private fun startForegroundWithNotification() {
        ensureChannel()
        if (monitoringStartedAtMs == 0L) {
            monitoringStartedAtMs = System.currentTimeMillis()
            // Settle re-post: ~60 s in, the verbose detail block
            // collapses to the compact live line by itself.
            scope.launch {
                kotlinx.coroutines.delay(
                    ProtectionNotificationComposer.SETTLE_MS + 500L,
                )
                updateNotification()
            }
        }
        // Android 14+ requires the foreground-service type at start time;
        // the manifest declares specialUse (screenshot-06: screen-off
        // monitoring keeps running as a Foreground Service).
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(), fgsType)
        lastNotifKey = pendingNotifKey
    }

    // Repost guard: identical unified content never re-posts
    // (re-posting resets the OEM island chip for no change).
    @Volatile private var pendingNotifKey: String? = null
    @Volatile private var lastNotifKey: String? = null

    private fun updateNotification() {
        if (!engineEstablished && tunInterface == null) return
        runCatching {
            val notification = buildNotification()
            if (pendingNotifKey != lastNotifKey) {
                getSystemService(NotificationManager::class.java)
                    ?.notify(NOTIF_ID, notification)
                lastNotifKey = pendingNotifKey
            }
        }
    }

    private fun ensureChannel() = ensureChannels(this)

    private fun buildNotification(): Notification {
        val session = _egressState.value
        val egressContent = VpnNotificationMapper.map(
            session,
            AndroidNotificationStrings(),
            suggestionsAvailable = suggestionsAvailable(session),
        )
        // Screenshot-06: tapping the notification opens the Network
        // Intelligence page specifically (extra routed by MainActivity).
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java)
                .putExtra(VpnNavIntents.EXTRA_OPEN_SCREEN, VpnNavIntents.SCREEN_NETWORK_TRACKING)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopMonitoringIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LocalVpnService::class.java)
                .setAction(ACTION_STOP_MONITORING),
            PendingIntent.FLAG_IMMUTABLE,
        )
        // Persistent VPN notification (v2.1.1): fixed title, live mode +
        // protections + threat-count lines, Open / Stop actions. Danger
        // alerts remain separate tiered notifications.
        val modeLine = when {
            // Connected: the mapper line carries country + exit IP;
            // the title already names the locked country (v2.1.4:
            // short titles that never truncate).
            egressContent != null -> egressContent.text
            else -> getString(R.string.v211_notif_mode_monitoring)
        }
        // v2.1.2: same single-source derivation as every UI surface —
        // actual service state decides, the preference is only intent.
        val monitoringSnapshot = com.appcontrol.pro.v2.platform
            .MonitoringStateDerivation.derive(
                phase = if (engineEstablished) {
                    com.appcontrol.pro.v2.platform.MonitoringStateDerivation
                        .ServicePhase.ON
                } else {
                    com.appcontrol.pro.v2.platform.MonitoringStateDerivation
                        .ServicePhase.STARTING
                },
                userEnabled = com.appcontrol.pro.v2.platform
                    .MonitoringSettings.isEnabled(this),
                serviceRunning = engineEstablished,
                egressActive = session !is VpnSessionState.Idle,
            )
        val protectionsLine = if (
            monitoringSnapshot.monitoringActive ||
            (monitoringSnapshot.isStarting && monitoringSnapshot.userEnabled)
        ) {
            getString(R.string.v211_notif_protections)
        } else {
            getString(R.string.v211_notif_protections_monitoring_off)
        }
        val threatsLine = if (lastThreatCount > 0) {
            resources.getQuantityString(
                R.plurals.v211_notif_threats, lastThreatCount, lastThreatCount,
            )
        } else {
            getString(R.string.v211_notif_threats_none)
        }
        // Enhanced monitoring notification (v2.1.4 Live Island,
        // spec §8): monitoring / threat / browser protection
        // statuses, Live Island surface status, the Latest live
        // line and unresolved-vs-blocked counts — updated in
        // place, silent. When the island presentation falls back
        // to this notification it also carries the island's
        // actions with the same confirmation rules. Title stays
        // the short protection title; the honest mode line stays
        // in the expanded text. Mode Off keeps the legacy lines.
        val liveRender = com.appcontrol.pro.v2.platform.LiveIsland.render.value
        val liveStrings = com.appcontrol.pro.v2.platform.AndroidLiveIslandStrings(this)
        val islandMode = liveRender.mode
        val liveContent = if (islandMode != com.appcontrol.pro.v2.platform
                .IslandPresentationMode.OFF
        ) {
            com.appcontrol.pro.v2.platform.LiveIslandContentBuilder
                .build(liveRender.state, liveStrings, liveRender.displayOptions)
        } else {
            null
        }
        val islandStatusLine = when (liveRender.presentation) {
            com.appcontrol.pro.v2.platform.IslandPresentation.NATIVE ->
                getString(R.string.v214_live_island_notif_status_native)
            com.appcontrol.pro.v2.platform.IslandPresentation.CUSTOM ->
                getString(R.string.v214_live_island_notif_status_custom)
            com.appcontrol.pro.v2.platform.IslandPresentation.NOTIFICATION ->
                getString(R.string.v214_live_island_notif_status_notification)
            com.appcontrol.pro.v2.platform.IslandPresentation.OFF -> null
        }
        val unresolvedLine = when (val s = liveRender.state) {
            is com.appcontrol.pro.v2.platform.LiveIslandUiState.Live ->
                s.badge?.let { liveStrings.unresolvedLine(it.count, s.blockedCount) }
            is com.appcontrol.pro.v2.platform.LiveIslandUiState.Warning ->
                liveStrings.unresolvedLine(s.totalEntries, s.blockedCount)
            is com.appcontrol.pro.v2.platform.LiveIslandUiState.AllowedTransient ->
                s.badge?.let { liveStrings.unresolvedLine(it.count, 0) }
            else -> null
        }
        // Settle (Jit, 9 Dec 2026): the verbose detail block
        // (protections + island status + "no threats yet") shows
        // for the first minute, then collapses to the compact
        // live line by itself. The live line, mode, unresolved
        // counts and a nonzero blocked count always stay.
        val settled = ProtectionNotificationComposer.isSettled(
            monitoringStartedAtMs,
            System.currentTimeMillis(),
        )
        // Protection frame (mode / protections / island status /
        // unresolved / threats) — appended after the live
        // content in the single notification.
        val frameText = ProtectionNotificationComposer.composeBigText(
            settled = settled,
            latestLine = null,
            modeLine = modeLine,
            protectionsLine = protectionsLine,
            islandStatusLine = islandStatusLine,
            unresolvedLine = unresolvedLine,
            threatsLine = threatsLine,
            threatCount = lastThreatCount,
        )
        val serviceActions = buildList {
            add(
                NotificationCompat.Action.Builder(
                    0, getString(R.string.v211_notif_open), openIntent,
                ).build(),
            )
            if (egressContent?.showStopVpn == true) {
                val stopVpnIntent = PendingIntent.getService(
                    this@LocalVpnService,
                    2,
                    Intent(this@LocalVpnService, LocalVpnService::class.java)
                        .setAction(ACTION_STOP_VPN),
                    PendingIntent.FLAG_IMMUTABLE,
                )
                add(
                    NotificationCompat.Action.Builder(
                        0, getString(R.string.vpnmode_notif_stop_vpn), stopVpnIntent,
                    ).build(),
                )
            }
            add(
                NotificationCompat.Action.Builder(
                    0, getString(R.string.v212_notif_stop_monitoring), stopMonitoringIntent,
                ).build(),
            )
        }
        // ONE notification (Jit, 9 Dec 2026): live content in
        // full + protection frame; promoted in NATIVE so the
        // same notification is the island pill. A dismissed
        // live line shows the frame only.
        if (liveContent != null && !liveRender.liveLineDismissed) {
            pendingNotifKey = listOf(
                com.appcontrol.pro.v2.platform.LiveIsland
                    .nativeContentKey(liveRender, liveContent),
                egressContent?.title.orEmpty(),
                frameText,
                liveRender.presentation.name,
            ).joinToString("|")
            return com.appcontrol.pro.v2.platform.LiveIsland.buildUnifiedNotification(
                context = this,
                render = liveRender,
                content = liveContent,
                frameTitle = egressContent?.title,
                frameSuffix = frameText,
                publicText = modeLine,
                extraActions = serviceActions,
            )
        }
        pendingNotifKey = "frame|" + listOf(
            egressContent?.title.orEmpty(), frameText,
            liveRender.presentation.name, liveRender.liveLineDismissed.toString(),
        ).joinToString("|")
        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            // Short titles only (v2.1.4): the egress title
            // ("VPN · India locked") while Global VPN is active,
            // otherwise the short fixed protection title.
            .setContentTitle(
                egressContent?.title ?: getString(R.string.v211_vpn_notif_title),
            )
            .setContentText(modeLine)
            .setStyle(NotificationCompat.BigTextStyle().bigText(frameText))
            // No traffic data on the lock screen by default
            // (spec §11): the public version carries only the
            // title + mode line, never an IP or app name.
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(
                NotificationCompat.Builder(this, CHANNEL_ID)
                    .setSmallIcon(R.mipmap.ic_launcher)
                    .setContentTitle(
                        egressContent?.title ?: getString(R.string.v211_vpn_notif_title),
                    )
                    .setContentText(modeLine)
                    .build(),
            )
        serviceActions.forEach { builder.addAction(it) }
        return builder.build()
    }

    private fun suggestionsAvailable(session: VpnSessionState): Boolean {
        val waiting = session as? VpnSessionState.Waiting ?: return false
        if (waiting.reason != WaitingReason.NO_SERVERS) return false
        return runCatching {
            PoolRepository.countriesOf(ensurePool().loadCached().servers)
                .any { it.available && it.code != waiting.countryCode }
        }.getOrDefault(false)
    }

    private inner class AndroidNotificationStrings : VpnNotificationStrings {
        override fun titleLocked(countryName: String): String =
            getString(R.string.vpnmode_notif_title_locked, countryName)

        override fun probing(countryName: String): String =
            getString(R.string.vpnmode_notif_probing, countryName)

        override fun trying(attempt: Int, total: Int, serverHost: String): String =
            getString(R.string.vpnmode_notif_trying, attempt, total, serverHost)

        override fun verifying(serverHost: String): String =
            getString(R.string.vpnmode_notif_verifying, serverHost)

        override fun connected(countryName: String, publicIp: String): String =
            getString(R.string.vpnmode_notif_connected, countryName, publicIp)

        override fun reconnecting(attempt: Int, total: Int): String =
            getString(R.string.vpnmode_notif_reconnecting, attempt, total)

        override fun searching(countryName: String): String =
            getString(R.string.vpnmode_notif_searching, countryName)

        override fun searchingWithSuggestions(countryName: String): String =
            getString(R.string.vpnmode_notif_searching_suggestions, countryName)

        override fun waitingCooldown(countryName: String, seconds: Long): String =
            getString(R.string.vpnmode_notif_cooldown, countryName, seconds)

        override fun waitingBackoff(seconds: Long): String =
            getString(R.string.vpnmode_notif_backoff, seconds)

        override fun failed(message: String): String =
            getString(R.string.vpnmode_notif_failed)
    }

    companion object {
        private const val CATALOG_WAIT_MS = 6_000L
        private const val CATALOG_MIN_INTERVAL_MS = 20_000L
        private const val CATALOG_TOTAL_TIMEOUT_MS = 60_000L

        const val ACTION_START = "com.appcontrol.pro.VPN_START"
        const val ACTION_STOP = "com.appcontrol.pro.VPN_STOP"
        const val ACTION_STOP_MONITORING = "com.appcontrol.pro.VPN_STOP_MONITORING"
        const val ACTION_SET_EGRESS = "com.appcontrol.pro.VPN_SET_EGRESS"
        const val ACTION_EGRESS_DIRECT = "com.appcontrol.pro.VPN_EGRESS_DIRECT"
        const val ACTION_STOP_VPN = "com.appcontrol.pro.VPN_STOP_VPN"
        const val ACTION_REFRESH_NOTIFICATION = "com.appcontrol.pro.VPN_REFRESH_NOTIFICATION"
        const val ACTION_RESTART_TUN = "com.appcontrol.pro.VPN_RESTART_TUN"
        const val EXTRA_THREAT_COUNT = "threat_count"
        const val EXTRA_COUNTRY = "com.appcontrol.pro.EXTRA_COUNTRY"
        // ONE notification (Jit, 9 Dec 2026): the FGS
        // notification IS the Live Island notification (same
        // id + channel), so the shade never shows two Amar
        // Security notifications for one live state.
        private const val CHANNEL_ID = com.appcontrol.pro.v2.platform.LiveIsland.CHANNEL_ID
        private const val SECURITY_CHANNEL_ID = "acp_vpn_security"
        private const val NOTIF_ID = com.appcontrol.pro.v2.platform.LiveIsland.NOTIF_ID
        private const val SECURITY_NOTIF_ID = 4202

        /**
         * Creates both VPN channels (persistent protection status +
         * wrong-country security alerts). Also called early by
         * NotificationChannels.ensureAll so the channels exist in
         * system settings before the notification-permission request.
         */
        fun ensureChannels(context: android.content.Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            // The single notification's channel (Live Island).
            com.appcontrol.pro.v2.platform.LiveIsland.ensureChannel(context)
            nm.createNotificationChannel(
                NotificationChannel(
                    SECURITY_CHANNEL_ID,
                    context.getString(R.string.vpnmode_security_channel_name),
                    NotificationManager.IMPORTANCE_HIGH,
                ),
            )
        }

        /** Set by TrackingController while it manages the service. */
        @Volatile
        var listener: Listener? = null

        /**
         * True while Amar's own unified engine (monitoring and/or
         * Global VPN) is running. The posture producer uses this to
         * exclude Amar's own VPN from "another VPN" dangers (G4).
         */
        @Volatile
        var isRunning: Boolean = false
            private set

        private val _egressState = MutableStateFlow<VpnSessionState>(VpnSessionState.Idle)

        /** Refreshes the persistent notification (threat count/mode). */
        fun refreshNotification(context: android.content.Context, threatCount: Int = -1) {
            if (!isRunning) return
            runCatching {
                val intent = Intent(context, LocalVpnService::class.java)
                    .setAction(ACTION_REFRESH_NOTIFICATION)
                if (threatCount >= 0) intent.putExtra(EXTRA_THREAT_COUNT, threatCount)
                context.startService(intent)
            }
        }

        /** Rebuilds the TUN after a bypass-list change (no-op when off). */
        fun restartTun(context: android.content.Context) {
            if (!isRunning) return
            runCatching {
                context.startService(
                    Intent(context, LocalVpnService::class.java).setAction(ACTION_RESTART_TUN),
                )
            }
        }

        /** Live Global VPN session state (service-owned). */
        val egressState: StateFlow<VpnSessionState> = _egressState.asStateFlow()
    }
}
