package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.SystemAppClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Real actionability (v2.1.4, Worker E): only actions that can
 * actually be taken for that specific app are ever suggested.
 */
class ActionAvailabilityTest {

    private fun app(
        pkg: String = "com.example.app",
        system: Boolean = false,
        uid: Int = 10123,
    ): AppRef = AppRef(
        packageName = pkg, label = "Example", uid = uid, isSystem = system,
        versionCode = 1, installer = if (system) null else "com.android.vending",
        firstInstallMs = 0, lastUpdateMs = 0, hasLauncher = true,
    )

    private fun signals(
        granted: Set<String> = emptySet(),
        overlay: Boolean = false,
        canInstall: Boolean = false,
        removable: Set<String> = emptySet(),
        removableKnown: Boolean = true,
        updatedSystemApp: Boolean = false,
        persistent: Boolean = false,
        enabled: Boolean = true,
        defaultSms: Boolean = false,
        defaultLauncher: Boolean = false,
    ): AppSignals = AppSignals(
        packageName = "com.example.app",
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = false,
        isDeviceAdminEnabled = false,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = overlay,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = true,
        signingDigest = "digest",
        previousSigningDigest = null,
        sourceDir = "/data/app/com.example.app/base.apk",
        splitCount = 0,
        isDefaultSms = defaultSms,
        isDefaultDialer = false,
        isDefaultLauncher = defaultLauncher,
        isActiveIme = false,
        isUpdatedSystemApp = updatedSystemApp,
        isPersistent = persistent,
        removablePermissions = removable,
        removablePermissionsKnown = removableKnown,
        canInstallPackages = canInstall,
        isEnabled = enabled,
    )

    private fun perms(vararg names: String): Set<String> =
        names.map { "android.permission.$it" }.toSet()

    @Test
    fun userAppRuntimePermissionChangeableAndUninstallAvailable() {
        val availability = ActionAvailabilityResolver.resolve(
            app(), signals(
                granted = perms("READ_SMS", "INTERNET"),
                removable = perms("READ_SMS"),
            ),
            SystemAppClass.USER,
            DeviceCapabilities.DEFAULT,
        )
        assertTrue(availability.isChangeable("android.permission.READ_SMS"))
        assertNotNull(availability.uninstallApp)
        val best = BestActionSelector.best(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = perms("READ_SMS"),
            hasAnomalousRuntime = true,
        )
        assertEquals(ActionKind.REVOKE_RUNTIME_PERMISSION, best?.kind)
        assertEquals(ExecutionPath.GUIDED_SETTINGS, best?.path)
    }

    @Test
    fun oemSpecialAccessOnlyLeadsWithDisable() {
        // #14 (Libra class, Jit 9 Dec 2026): Vivo protects its
        // own apps' special-access app-ops — removal reads
        // back DEFAULT and fails. For an OEM app flagged only
        // for special access, Disable (the action that works)
        // leads; removal stays available after it.
        val flagged = perms("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES")
        val availability = ActionAvailabilityResolver.resolve(
            app(pkg = "com.vivo.pie", system = true),
            signals(
                granted = flagged + perms("INTERNET"),
                overlay = true,
                canInstall = true,
                removable = flagged,
            ).copy(packageName = "com.vivo.pie"),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = true),
        )
        val ordered = BestActionSelector.ordered(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = flagged,
            oemProtectedSpecialAccess = true,
        )
        assertEquals(ActionKind.DISABLE_APP, ordered.firstOrNull()?.kind)
        assertTrue(
            ordered.any { it.kind == ActionKind.SPECIAL_ACCESS_TOGGLE },
        )
        // Without the OEM protection signal, removal leads.
        val plain = BestActionSelector.ordered(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = flagged,
        )
        assertEquals(
            ActionKind.SPECIAL_ACCESS_TOGGLE, plain.firstOrNull()?.kind,
        )
    }

    @Test
    fun shizukuConnectedChoosesAutoPath() {
        val availability = ActionAvailabilityResolver.resolve(
            app(), signals(
                granted = perms("READ_SMS", "INTERNET"),
                removable = perms("READ_SMS"),
            ),
            SystemAppClass.USER,
            DeviceCapabilities(shizukuConnected = true),
        )
        val best = BestActionSelector.best(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = perms("READ_SMS"),
            hasAnomalousRuntime = true,
        )
        assertEquals(ExecutionPath.AUTO_SHIZUKU, best?.path)
    }

    @Test
    fun systemSpecialAccessUnchangeableWithoutShizukuOrUpdate() {
        val availability = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("SYSTEM_ALERT_WINDOW", "INTERNET"),
                overlay = true,
            ),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities.DEFAULT,
        )
        assertTrue(!availability.isChangeable("android.permission.SYSTEM_ALERT_WINDOW"))
        // Lone unchangeable special access: no addressing action.
        assertNull(
            BestActionSelector.best(
                FindingDriver.PERMISSIONS, availability,
                flaggedPermissions = perms("SYSTEM_ALERT_WINDOW"),
            ),
        )
    }

    @Test
    fun systemSpecialAccessChangeableWithShizuku() {
        val availability = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("SYSTEM_ALERT_WINDOW", "INTERNET"),
                overlay = true,
            ),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = true),
        )
        assertTrue(availability.isChangeable("android.permission.SYSTEM_ALERT_WINDOW"))
        val best = BestActionSelector.best(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = perms("SYSTEM_ALERT_WINDOW"),
        )
        assertEquals(ActionKind.SPECIAL_ACCESS_TOGGLE, best?.kind)
        assertEquals(ExecutionPath.AUTO_SHIZUKU, best?.path)
    }

    @Test
    fun updatedSystemAppSpecialAccessChangeableGuided() {
        val availability = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("REQUEST_INSTALL_PACKAGES", "INTERNET"),
                canInstall = true,
                updatedSystemApp = true,
            ),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities.DEFAULT,
        )
        assertTrue(
            availability.isChangeable("android.permission.REQUEST_INSTALL_PACKAGES"),
        )
        val best = BestActionSelector.best(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = perms("REQUEST_INSTALL_PACKAGES"),
        )
        assertEquals(ExecutionPath.GUIDED_SETTINGS, best?.path)
    }

    @Test
    fun ineffectiveSpecialAccessIsNeverAnOption() {
        val availability = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "INTERNET"),
                overlay = false,
                canInstall = false,
            ),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = true),
        )
        assertTrue(availability.permissionOptions.isEmpty())
        assertNull(
            BestActionSelector.best(
                FindingDriver.PERMISSIONS, availability,
                flaggedPermissions = perms("SYSTEM_ALERT_WINDOW"),
            ),
        )
    }

    @Test
    fun twoUnchangeableSpecialAccessesListWithBgDataMitigation() {
        // Audit §G.3 seam: Albums (overlay + install-packages,
        // both effective, both locked) lists with the verified
        // background-data mitigation; a lone overlay stays silent.
        val availability = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "INTERNET"),
                overlay = true,
                canInstall = true,
            ),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities.DEFAULT,
        )
        val best = BestActionSelector.best(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = perms("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"),
        )
        assertEquals(ActionKind.BACKGROUND_DATA_OFF, best?.kind)
        val loneOverlay = BestActionSelector.best(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = perms("SYSTEM_ALERT_WINDOW"),
        )
        assertNull("lone unchangeable overlay stays silent", loneOverlay)
        val loneInstall = BestActionSelector.best(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = perms("REQUEST_INSTALL_PACKAGES"),
        )
        assertEquals(
            "install-packages alone is a real install vector: mitigation lists",
            ActionKind.BACKGROUND_DATA_OFF, loneInstall?.kind,
        )
    }

    @Test
    fun nonDisableableSystemAppOffersNoDisableOrUninstall() {
        val availability = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("READ_SMS", "INTERNET"),
                removable = perms("READ_SMS"),
                persistent = true,
            ),
            SystemAppClass.AOSP_CORE,
            DeviceCapabilities(shizukuConnected = true),
        )
        assertNull(availability.disableApp)
        assertNull(availability.uninstallApp)
        val ordered = BestActionSelector.ordered(
            FindingDriver.MALWARE, availability,
        )
        assertTrue(ordered.none { it.kind == ActionKind.DISABLE_APP })
        assertTrue(ordered.none { it.kind == ActionKind.UNINSTALL_APP })
    }

    @Test
    fun roleHolderAndDisabledAppCannotBeDisabled() {
        val roleHolder = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("INTERNET"), defaultSms = true,
            ),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = true),
        )
        assertNull(roleHolder.disableApp)
        val disabled = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("INTERNET"), enabled = false,
            ),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = true),
        )
        assertNull(disabled.disableApp)
    }

    @Test
    fun backgroundDataOffAvailabilityRules() {
        val base = signals(granted = perms("READ_SMS", "INTERNET"))
        val available = ActionAvailabilityResolver.resolve(
            app(system = true), base, SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities.DEFAULT,
        )
        assertNotNull(available.backgroundDataOff)
        val alreadyRestricted = ActionAvailabilityResolver.resolve(
            app(system = true), base, SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities.DEFAULT, bgDataAlreadyRestricted = true,
        )
        assertNull(alreadyRestricted.backgroundDataOff)
        val noInternet = ActionAvailabilityResolver.resolve(
            app(system = true), signals(granted = perms("READ_SMS")),
            SystemAppClass.OEM_PREINSTALLED, DeviceCapabilities.DEFAULT,
        )
        assertNull(noInternet.backgroundDataOff)
    }

    @Test
    fun networkTogglesOnlyWhenDeviceExposesThem() {
        val without = ActionAvailabilityResolver.resolve(
            app(system = true), signals(granted = perms("INTERNET")),
            SystemAppClass.OEM_PREINSTALLED, DeviceCapabilities.DEFAULT,
        )
        assertNull(without.dataNetworkOff)
        assertNull(without.wifiOff)
        val with = ActionAvailabilityResolver.resolve(
            app(system = true), signals(granted = perms("INTERNET")),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(perAppNetworkToggles = true),
        )
        assertNotNull(with.dataNetworkOff)
        assertNotNull(with.wifiOff)
        assertEquals(ExecutionPath.GUIDED_SETTINGS, with.dataNetworkOff?.path)
    }

    @Test
    fun vpnBlockNeedsProtectionAndDestination() {
        val noDestination = ActionAvailabilityResolver.resolve(
            app(), signals(granted = perms("INTERNET")),
            SystemAppClass.USER,
            DeviceCapabilities(vpnProtectionRunning = true),
        )
        assertNull(noDestination.vpnBlock)
        val withDestination = ActionAvailabilityResolver.resolve(
            app(), signals(granted = perms("INTERNET")),
            SystemAppClass.USER,
            DeviceCapabilities(vpnProtectionRunning = true),
            hasRecordedDestination = true,
        )
        assertNotNull(withDestination.vpnBlock)
        assertEquals(ExecutionPath.IN_APP, withDestination.vpnBlock?.path)
    }

    @Test
    fun anomalousRuntimeFallsBackToBackgroundDataMitigation() {
        // Albums-like: permissions cannot change, background data
        // can — the suggestion is background-data OFF (mitigation).
        val availability = ActionAvailabilityResolver.resolve(
            app(system = true), signals(
                granted = perms("READ_SMS", "INTERNET"),
                removable = emptySet(),
            ),
            SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(perAppNetworkToggles = true),
        )
        val best = BestActionSelector.best(
            FindingDriver.PERMISSIONS, availability,
            flaggedPermissions = perms("READ_SMS"),
            hasAnomalousRuntime = true,
        )
        assertEquals(ActionKind.BACKGROUND_DATA_OFF, best?.kind)
        assertEquals(ExecutionPath.GUIDED_SETTINGS, best?.path)
    }

    @Test
    fun malwareAlwaysHasAnAction() {
        val availability = ActionAvailabilityResolver.resolve(
            app(system = true, uid = 1000), signals(
                granted = perms("INTERNET"), persistent = true,
            ),
            SystemAppClass.AOSP_CORE,
            DeviceCapabilities.DEFAULT,
        )
        val best = BestActionSelector.best(FindingDriver.MALWARE, availability)
        assertNotNull("malware always lists with true containment", best)
        assertEquals(ActionKind.OPEN_EXACT_SETTINGS, best?.kind)
    }

    @Test
    fun lockdownExemptionNeedsGoogleCertAndPlayStore() {
        val googleCert = "a".repeat(64)
        val list = TrustedList(
            entries = emptyList(),
            googleCertSha256s = setOf(googleCert),
            googlePrefixes = listOf("com.google", "com.android"),
            listVersion = "test",
        )
        fun sig(certs: Set<String>) = signals().copy(signingCertSha256s = certs)
        val gmail = app(pkg = "com.google.android.gm").copy(
            installer = "com.android.vending",
        )
        assertTrue(LockdownExemption.isExempt(list, gmail, sig(setOf(googleCert))))
        // Sideloaded Google-namespace app: not exempt.
        val sideloaded = gmail.copy(installer = null)
        assertTrue(!LockdownExemption.isExempt(list, sideloaded, sig(setOf(googleCert))))
        assertTrue(LockdownExemption.isGoogleVerified(list, sideloaded, sig(setOf(googleCert))))
        // Google namespace, wrong signer (impostor): never verified.
        assertTrue(!LockdownExemption.isGoogleVerified(list, gmail, sig(setOf("b".repeat(64)))))
        // Non-Google package with a Google cert: not a Google app.
        val other = app(pkg = "com.example.app").copy(installer = "com.android.vending")
        assertTrue(!LockdownExemption.isExempt(list, other, sig(setOf(googleCert))))
        // Empty list verifies nothing.
        assertTrue(!LockdownExemption.isExempt(TrustedList.EMPTY, gmail, sig(setOf(googleCert))))
    }

    @Test
    fun mitigatedWarningDeductsHalf() {
        val danger = com.appcontrol.pro.v2.domain.Danger(
            id = "test-mitigated",
            app = app(system = true),
            kind = com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO,
            severity = com.appcontrol.pro.v2.domain.DangerSeverity.HIGH,
            title = "t", reason = "r", evidence = "e",
            action = null,
            systemClass = SystemAppClass.OEM_PREINSTALLED,
        )
        assertEquals(92, ScoreEngine.score(listOf(danger)))
        assertEquals(96, ScoreEngine.score(listOf(danger.copy(mitigated = true))))
        // Mitigated stays fixable (full resolution restores all).
        val path = ScoreEngine.pathToFull(
            listOf(danger.copy(mitigated = true)), shizukuChangeable = false,
        )
        assertEquals(100, path.reachableScore)
    }
}
