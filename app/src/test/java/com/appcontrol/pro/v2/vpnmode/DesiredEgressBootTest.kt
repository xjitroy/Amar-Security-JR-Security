package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import android.provider.Settings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DesiredEgressBootTest {
    private val context get() = RuntimeEnvironment.getApplication()

    @Before
    fun reset() {
        context.getSharedPreferences(DesiredEgress.PREFS_NAME, Context.MODE_PRIVATE)
            .edit().clear().apply()
        Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, 41)
    }

    @Test
    fun rebootKeepsCountrySelectionWithoutReconnectingGlobalVpn() {
        DesiredEgress.save(context, EgressSelection.Country("CA"), active = true)
        Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, 42)
        assertNull(DesiredEgress.activeCountry(context))
        assertEquals("CA", DesiredEgress.selectedCountry(context))
    }

    @Test
    fun explicitlyStartedSessionCanRecoverWithinSameBoot() {
        DesiredEgress.save(context, EgressSelection.Country("IN"), active = true)
        assertEquals("IN", DesiredEgress.activeCountry(context))
    }

    @Test
    fun stoppedSessionCannotRecover() {
        val country = EgressSelection.Country("IN")
        DesiredEgress.save(context, country, active = true)
        DesiredEgress.save(context, country, active = false)
        assertNull(DesiredEgress.activeCountry(context))
        assertEquals("IN", DesiredEgress.selectedCountry(context))
    }

    @Test
    fun previousVersionsUnstampedSessionDoesNotStartOnUpgrade() {
        context.getSharedPreferences(DesiredEgress.PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString(DesiredEgress.KEY_COUNTRY, "US")
            .putBoolean(DesiredEgress.KEY_ACTIVE, true).apply()
        assertNull(DesiredEgress.activeCountry(context))
        assertEquals("US", DesiredEgress.selectedCountry(context))
    }

    @Test
    fun missingBootIdentityDoesNotResumeAPersistedSession() {
        DesiredEgress.save(context, EgressSelection.Country("IN"), active = true)
        Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
        assertNull(DesiredEgress.activeCountry(context))
    }

    @Test
    fun explicitConnectWorksWithinProcessWhenBootIdentityIsUnavailable() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
        DesiredEgress.save(context, EgressSelection.Country("IN"), active = true)
        assertEquals("IN", DesiredEgress.activeCountry(context))
    }
}
