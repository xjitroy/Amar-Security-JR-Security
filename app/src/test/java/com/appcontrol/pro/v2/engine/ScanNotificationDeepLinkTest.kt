package com.appcontrol.pro.v2.engine

import android.app.Application
import android.app.PendingIntent
import android.content.Intent
import com.appcontrol.pro.MainActivity
import com.appcontrol.pro.v2.vpnmode.VpnNavIntents
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, manifest = Config.NONE, sdk = [34])
class ScanNotificationDeepLinkTest {
    @Test
    fun repeatedVpnNotificationUpdatesCannotReplaceScanDestination() {
        val context = RuntimeEnvironment.getApplication()
        val scan = ScanService.progressOpenIntent(context)
        // LocalVpnService's persistent notification uses this token.
        val vpn = PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java)
                .putExtra(VpnNavIntents.EXTRA_OPEN_SCREEN, VpnNavIntents.SCREEN_NETWORK_TRACKING)
                .addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP,
                ),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        assertNotEquals(scan, vpn)
        assertEquals(ScanService.ACTION_OPEN_PROGRESS, shadowOf(scan).savedIntent.action)
        assertNull(shadowOf(scan).savedIntent.getStringExtra(VpnNavIntents.EXTRA_OPEN_SCREEN))
        assertEquals(scan, ScanService.progressOpenIntent(context))
        assertEquals(
            VpnNavIntents.SCREEN_NETWORK_TRACKING,
            shadowOf(vpn).savedIntent.getStringExtra(VpnNavIntents.EXTRA_OPEN_SCREEN),
        )
    }
}
