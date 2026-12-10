package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.screens.friendlyAppLabel
import com.appcontrol.pro.ui.v2.screens.safeListCanKeepSafe
import com.appcontrol.pro.ui.v2.screens.safeListPickerVisible
import com.appcontrol.pro.ui.v2.state.SafeListPickerAppUi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Safe List picker visibility (v2.1.4, Worker J): search
 * matches label/package; launcher-less system apps stay hidden
 * until the toggle; safe-listed apps always show so they can
 * be removed from the picker.
 */
class SafeListPickerTest {

    private fun app(
        pkg: String,
        label: String,
        isSystem: Boolean = false,
        hasLauncher: Boolean = true,
        safeListed: Boolean = false,
        malwareMatched: Boolean = false,
    ): SafeListPickerAppUi = SafeListPickerAppUi(
        packageName = pkg,
        label = label,
        isSystemApp = isSystem,
        hasLauncher = hasLauncher,
        safeListed = safeListed,
        malwareMatched = malwareMatched,
    )

    private val apps = listOf(
        app("com.example.bank", "Bank"),
        app("com.example.chat", "Chat"),
        app(
            "com.oem.service", "OEM Service",
            isSystem = true, hasLauncher = false,
        ),
        app(
            "com.oem.gallery", "Gallery",
            isSystem = true, hasLauncher = true,
        ),
        app(
            "com.oem.safe", "Safe Service",
            isSystem = true, hasLauncher = false, safeListed = true,
        ),
    )

    @Test
    fun systemAppsWithoutLauncherHiddenUntilToggle() {
        val hidden = safeListPickerVisible(apps, "", showSystemApps = false)
        assertEquals(
            listOf("com.example.bank", "com.example.chat", "com.oem.gallery", "com.oem.safe"),
            hidden.map { it.packageName },
        )
        val shown = safeListPickerVisible(apps, "", showSystemApps = true)
        assertEquals(apps.size, shown.size)
    }

    /**
     * J-2 (v2.1.4 polish): "Keep safe" is never offered for a
     * malware-matched app — malware overrides the safe list,
     * so the offer would contradict the outcome.
     */
    @Test
    fun keepSafeNeverOfferedForMalwareMatchedApps() {
        assertFalse(
            safeListCanKeepSafe(
                app("com.evil.fakebank", "FakeBank", malwareMatched = true),
            ),
        )
        assertTrue(safeListCanKeepSafe(app("com.example.bank", "Bank")))
        assertTrue(
            safeListCanKeepSafe(
                app(
                    "com.oem.gallery", "Gallery",
                    isSystem = true, hasLauncher = true,
                ),
            ),
        )
    }

    /**
     * H-10 (v2.1.4 polish): package-like labels never reach
     * the user raw on Danger Mode / Safe List surfaces.
     */
    @Test
    fun friendlyAppLabelHidesRawPackageIds() {
        assertEquals(
            "Federatedcompute",
            friendlyAppLabel(
                "com.google.android.federatedcompute",
                "com.google.android.federatedcompute",
            ),
        )
        assertEquals(
            "Phonemgmt",
            friendlyAppLabel("com.vivo.phonemgmt", "com.vivo.phonemgmt"),
        )
        assertEquals("FakeBank", friendlyAppLabel("FakeBank", "com.evil.fakebank"))
        assertEquals(
            "My App",
            friendlyAppLabel("My App", "com.example.myapp"),
        )
        assertEquals(
            "Federatedcompute",
            friendlyAppLabel("com.google.android.federatedcompute"),
        )
    }

    @Test
    fun queryMatchesLabelAndPackageCaseInsensitively() {
        assertEquals(
            listOf("com.example.bank"),
            safeListPickerVisible(apps, "bank", showSystemApps = false)
                .map { it.packageName },
        )
        assertEquals(
            listOf("com.example.chat"),
            safeListPickerVisible(apps, "EXAMPLE.CHAT", showSystemApps = false)
                .map { it.packageName },
        )
        assertEquals(
            emptyList<String>(),
            safeListPickerVisible(apps, "nope", showSystemApps = true)
                .map { it.packageName },
        )
    }
}
