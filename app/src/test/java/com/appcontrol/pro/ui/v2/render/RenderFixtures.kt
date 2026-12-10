package com.appcontrol.pro.ui.v2.render

import android.content.Context
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.DangerFindingMapping
import com.appcontrol.pro.ui.v2.state.BatteryAppItem
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.ui.v2.state.BatteryUiState
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.ScanPhase
import com.appcontrol.pro.ui.v2.state.TierUiState
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.PermissionRiskInfo
import com.appcontrol.pro.v2.domain.SystemAppClass

/**
 * Realistic render fixtures (v2.1.4 Worker C), modeled on Jit's
 * 8 Dec 2026 phone screenshots: Background Apps in No-Shizuku
 * mode with AirVid / Albums / Amar Office rows, and the threat
 * list with Albums / AlphaCamera / AI Captions permission cards.
 */
object RenderFixtures {

    // -- Background Apps ----------------------------------------------------

    fun batteryState(directControl: Boolean): BatteryUiState = BatteryUiState(
        shizukuStatus = if (directControl) {
            ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true)
        } else {
            ShizukuStatus.NotRunning
        },
        directControl = directControl,
        apps = listOf(
            BatteryAppItem(
                packageName = "com.airvid.app",
                appName = "AirVid",
                mode = BatteryMode.SMART,
                bucketInfo = "No background activity measured today",
            ),
            BatteryAppItem(
                packageName = "com.vivo.gallery",
                appName = "Albums",
                mode = BatteryMode.SMART,
                bucketInfo = "No background activity measured today",
            ),
            BatteryAppItem(
                packageName = "com.amar.office",
                appName = "Amar Office",
                mode = BatteryMode.DISABLE,
                bucketInfo = "≈ 8 min rough estimate · 3.2 MB background data",
            ),
            BatteryAppItem(
                packageName = "com.example.chat",
                appName = "Chat App",
                mode = BatteryMode.ALWAYS_ALLOW,
                bucketInfo = "≈ 25 min foreground-service time today",
            ),
            BatteryAppItem(
                packageName = "com.example.music",
                appName = "Music Player",
                mode = BatteryMode.SMART,
                bucketInfo = "≈ 42 min awake in the last 24 hours",
            ),
            BatteryAppItem(
                packageName = "com.example.sync",
                appName = "Sync Service",
                mode = BatteryMode.SMART,
                modeKnown = false,
                bucketInfo = "No background activity measured today",
            ),
        ),
    )

    // -- Bulk controls (Background Data / Notification Control) -------------

    fun bulkState(directControl: Boolean): BulkUiState = BulkUiState(
        shizukuStatus = if (directControl) {
            ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true)
        } else {
            ShizukuStatus.NotRunning
        },
        directControl = directControl,
        apps = listOf(
            BulkAppItem(
                packageName = "com.airvid.app",
                appName = "AirVid",
                state = BulkAppState.ALLOWED,
                detailLabel = "Background data: 34 MB today",
                selected = true,
            ),
            BulkAppItem(
                packageName = "com.vivo.gallery",
                appName = "Albums",
                state = BulkAppState.RESTRICTED,
                detailLabel = "Background data: 2 MB today",
            ),
            BulkAppItem(
                packageName = "com.example.chat",
                appName = "Chat App",
                state = BulkAppState.ENABLED,
                detailLabel = "128 notifications today",
                selected = true,
            ),
            BulkAppItem(
                packageName = "com.example.music",
                appName = "Music Player",
                state = BulkAppState.DISABLED,
                detailLabel = "3 notifications today",
            ),
            BulkAppItem(
                packageName = "com.example.sync",
                appName = "Sync Service",
                state = BulkAppState.UNKNOWN,
                detailLabel = "No background data today · State needs Shizuku",
            ),
            BulkAppItem(
                packageName = "com.android.phone",
                appName = "Phone Services",
                state = BulkAppState.ENABLED,
                detailLabel = "System service",
                eligible = false,
                ineligibleReason = "System service — cannot be changed",
            ),
        ),
    )

    // -- Threat findings -----------------------------------------------------

    private fun oemApp(pkg: String, label: String): AppRef = AppRef(
        packageName = pkg,
        label = label,
        uid = 10123,
        isSystem = true,
        versionCode = 1,
        installer = null,
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = true,
    )

    private fun userApp(pkg: String, label: String): AppRef = AppRef(
        packageName = pkg,
        label = label,
        uid = 10234,
        isSystem = false,
        versionCode = 1,
        installer = "com.android.vending",
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = true,
    )

    /**
     * The Albums card exactly as v2.1.3 produced it on Jit's
     * phone (screenshot 28028): locked special access scored as
     * anomalous, full risk-model evidence on the card face.
     */
    fun albumsDanger(): Danger = Danger(
        id = "combo-com.vivo.gallery",
        app = oemApp("com.vivo.gallery", "Albums"),
        kind = DangerKind.SENSITIVE_COMBO,
        severity = DangerSeverity.HIGH,
        title = "Sensitive permission combination",
        reason = "Albums is an app whose purpose could not be verified, but it can " +
            "draw over other apps, install other apps. That access is unusual for " +
            "this kind of app — review whether it really needs it.",
        evidence = "Risk score 36 (info >=15, warning >=30); purpose: unknown " +
            "(low confidence); source: preinstalled (oem_preinstalled); breakdown: " +
            "SYSTEM_ALERT_WINDOW anomalous for unknown +22; " +
            "REQUEST_INSTALL_PACKAGES anomalous for unknown +20; " +
            "OEM preinstalled baseline -6; combos: none; accessibility=false, " +
            "admin=false, listener=false, overlay=false",
        action = com.appcontrol.pro.v2.domain.DangerAction.OPEN_SETTINGS,
        systemClass = SystemAppClass.OEM_PREINSTALLED,
        targetPermissions = emptyList(),
        permissionRisk = PermissionRiskInfo(
            purposeKey = "PHOTOGRAPHY_MEDIA",
            drivingPermissions = listOf(
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ),
            comboKeys = emptyList(),
            actionablePermissions = emptyList(),
            bestActionKey = "BACKGROUND_DATA_OFF",
            availableActionKeys = listOf(
                "BACKGROUND_DATA_OFF",
                "DATA_NETWORK_OFF",
                "WIFI_OFF",
            ),
            inactivePermissions = listOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
            ),
        ),
    )

    fun alphaCameraDanger(): Danger = Danger(
        id = "combo-com.vivo.camera",
        app = oemApp("com.vivo.camera", "AlphaCamera"),
        kind = DangerKind.SENSITIVE_COMBO,
        severity = DangerSeverity.HIGH,
        title = "Sensitive permission combination",
        reason = "AlphaCamera is an app whose purpose could not be verified, but it can " +
            "draw over other apps, use the microphone, use the camera. That access is " +
            "unusual for this kind of app — review whether it really needs it.",
        evidence = "Risk score 44 (info >=15, warning >=30); purpose: unknown " +
            "(low confidence); source: preinstalled (oem_preinstalled); breakdown: " +
            "SYSTEM_ALERT_WINDOW anomalous for unknown +22; " +
            "RECORD_AUDIO anomalous for unknown +18; CAMERA anomalous for unknown +10; " +
            "OEM preinstalled baseline -6; combos: none; accessibility=false, " +
            "admin=false, listener=false, overlay=false",
        action = com.appcontrol.pro.v2.domain.DangerAction.OPEN_SETTINGS,
        systemClass = SystemAppClass.OEM_PREINSTALLED,
        targetPermissions = listOf(
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
        ),
        permissionRisk = PermissionRiskInfo(
            purposeKey = "PHOTOGRAPHY_MEDIA",
            drivingPermissions = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
            comboKeys = emptyList(),
            actionablePermissions = emptyList(),
            bestActionKey = null,
        ),
    )

    fun aiCaptionsDanger(): Danger = Danger(
        id = "combo-com.vivo.aicaptions",
        app = oemApp("com.vivo.aicaptions", "AI Captions"),
        kind = DangerKind.SENSITIVE_COMBO,
        severity = DangerSeverity.MEDIUM,
        title = "Sensitive permission combination",
        reason = "AI Captions is an app whose purpose could not be verified, but it can " +
            "draw over other apps. That access is unusual for this kind of app — " +
            "review whether it really needs it.",
        evidence = "Risk score 16 (info >=15, warning >=30); purpose: unknown " +
            "(low confidence); source: preinstalled (oem_preinstalled); breakdown: " +
            "SYSTEM_ALERT_WINDOW anomalous for unknown +22; " +
            "OEM preinstalled baseline -6; combos: none; accessibility=false, " +
            "admin=false, listener=false, overlay=false",
        action = com.appcontrol.pro.v2.domain.DangerAction.OPEN_SETTINGS,
        systemClass = SystemAppClass.OEM_PREINSTALLED,
        targetPermissions = emptyList(),
        permissionRisk = PermissionRiskInfo(
            purposeKey = "ACCESSIBILITY_TOOL",
            drivingPermissions = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
            comboKeys = emptyList(),
            actionablePermissions = emptyList(),
            bestActionKey = null,
        ),
    )

    /**
     * OEM preinstalled app with genuinely revocable risky runtime
     * permissions — the one permission card that SHOULD appear,
     * compact, with a working Remove-permission action.
     */
    fun oemRevocableDanger(): Danger = Danger(
        id = "combo-com.vivo.flashlight",
        app = oemApp("com.vivo.flashlight", "Flashlight"),
        kind = DangerKind.SENSITIVE_COMBO,
        severity = DangerSeverity.HIGH,
        title = "Sensitive permission combination",
        reason = "Flashlight is a simple utility app, but it can read your text " +
            "messages, read your contacts and track your exact location. A torch " +
            "app does not need that access — remove it to stay safe.",
        evidence = "Risk score 41 (info >=15, warning >=30); purpose: utility " +
            "(medium confidence); source: preinstalled (oem_preinstalled); breakdown: " +
            "READ_SMS anomalous for utility +20; READ_CONTACTS anomalous for utility +12; " +
            "ACCESS_FINE_LOCATION anomalous for utility +15; OEM preinstalled baseline -6; " +
            "combos: sms-internet; accessibility=false, admin=false, listener=false, overlay=false",
        action = com.appcontrol.pro.v2.domain.DangerAction.OPEN_SETTINGS,
        systemClass = SystemAppClass.OEM_PREINSTALLED,
        targetPermissions = listOf(
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.READ_SMS",
        ),
        permissionRisk = PermissionRiskInfo(
            purposeKey = "UTILITY",
            drivingPermissions = listOf(
                "android.permission.READ_SMS",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS",
            ),
            comboKeys = listOf("sms-internet"),
            actionablePermissions = listOf(
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS",
                "android.permission.READ_SMS",
            ),
            bestActionKey = "REVOKE_RUNTIME_PERMISSION",
            availableActionKeys = listOf(
                "REVOKE_RUNTIME_PERMISSION",
                "BACKGROUND_DATA_OFF",
                "DATA_NETWORK_OFF",
                "WIFI_OFF",
            ),
        ),
    )

    /** Red malware card (database fingerprint match on a user app). */
    /** Flagged-country review with a recorded destination (Jit, 9 Dec 2026). */
    fun flaggedDanger(): Danger = Danger(
        id = "flagged-com.android.chrome",
        app = userApp("com.android.chrome", "Chrome"),
        kind = DangerKind.FLAGGED_COUNTRY,
        severity = DangerSeverity.MEDIUM,
        title = "Connects to flagged countries",
        reason = "Chrome connected to servers in RU, which you marked as flagged.",
        evidence = "Connected to: 37.9.64.225. Countries: RU.",
        action = com.appcontrol.pro.v2.domain.DangerAction.RESTRICT_BG_DATA,
        destinationHost = null,
        destinationIp = "37.9.64.225",
        systemClass = SystemAppClass.USER,
    )

    fun malwareDanger(): Danger = Danger(
        id = "malware-com.fakebank.app",
        app = userApp("com.fakebank.app", "FakeBank"),
        kind = DangerKind.OFFLINE_MALWARE,
        severity = DangerSeverity.CRITICAL,
        title = "Known malware",
        reason = "FakeBank matches a known malware fingerprint in the protection " +
            "database. Remove it now — do not open it or enter any password.",
        evidence = "Known malware fingerprint (protection database match)",
        action = com.appcontrol.pro.v2.domain.DangerAction.UNINSTALL_APP,
        systemClass = SystemAppClass.USER,
    )

    /** Non-disableable OEM system app with a permission finding. */
    fun nonDisableableOemDanger(): Danger = Danger(
        id = "combo-com.vivo.albumshelper",
        app = oemApp("com.vivo.albumshelper", "Albums Helper"),
        kind = DangerKind.SENSITIVE_COMBO,
        severity = DangerSeverity.MEDIUM,
        title = "Sensitive permission combination",
        reason = "Albums Helper is an app whose purpose could not be verified, but it " +
            "can draw over other apps. That access is unusual for this kind of app — " +
            "review whether it really needs it.",
        evidence = "Risk score 16 (info >=15, warning >=30); purpose: unknown " +
            "(low confidence); source: preinstalled (oem_preinstalled); breakdown: " +
            "SYSTEM_ALERT_WINDOW anomalous for unknown +22; " +
            "OEM preinstalled baseline -6; combos: none; accessibility=false, " +
            "admin=false, listener=false, overlay=false",
        action = com.appcontrol.pro.v2.domain.DangerAction.OPEN_SETTINGS,
        systemClass = SystemAppClass.OEM_PREINSTALLED,
        targetPermissions = emptyList(),
        permissionRisk = PermissionRiskInfo(
            purposeKey = "PHOTOGRAPHY_MEDIA",
            drivingPermissions = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
            comboKeys = emptyList(),
            actionablePermissions = emptyList(),
            bestActionKey = null,
        ),
    )

    /** Malware fingerprint on a core system app (cannot be removed). */
    fun systemMalwareDanger(): Danger = Danger(
        id = "malware-com.android.systemhelper",
        app = AppRef(
            packageName = "com.android.systemhelper",
            label = "System Helper",
            uid = 1000,
            isSystem = true,
            versionCode = 1,
            installer = null,
            firstInstallMs = 0,
            lastUpdateMs = 0,
            hasLauncher = false,
        ),
        kind = DangerKind.OFFLINE_MALWARE,
        severity = DangerSeverity.CRITICAL,
        title = "Known malware",
        reason = "System Helper matches a known malware fingerprint in the " +
            "protection database.",
        evidence = "Known malware fingerprint (protection database match)",
        action = com.appcontrol.pro.v2.domain.DangerAction.OPEN_SETTINGS,
        systemClass = SystemAppClass.AOSP_CORE,
    )

    fun finding(
        context: Context,
        danger: Danger,
        shizukuConnected: Boolean = false,
        scorePoints: Int = 8,
        fixable: Boolean = false,
    ): DangerFinding = DangerFindingMapping.toFinding(
        danger = danger,
        context = context,
        shizukuConnected = shizukuConnected,
    ).copy(
        scorePoints = scorePoints,
        fixable = fixable,
        unfixableReason = if (fixable) {
            null
        } else {
            com.appcontrol.pro.v2.engine.UnfixableReason.SYSTEM_APP_CANNOT_REMOVE
        },
    )

    fun dashboardState(
        findings: List<DangerFinding>,
        shizukuConnected: Boolean = false,
        selected: DangerFinding? = null,
    ): DashboardUiState = DashboardUiState(
        shizukuStatus = if (shizukuConnected) {
            ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true)
        } else {
            ShizukuStatus.NotRunning
        },
        shizukuSettledConnected = shizukuConnected,
        score = 72,
        scanPhase = ScanPhase.DONE,
        dangers = findings,
        selectedDanger = selected,
        tier = TierUiState(usageAccess = true, notificationAccess = true, vpnConsented = true),
        offlineDbReady = true,
        offlineSignatureCount = 12_345,
    )
}
