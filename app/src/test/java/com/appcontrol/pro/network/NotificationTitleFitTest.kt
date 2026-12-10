package com.appcontrol.pro.network

import android.content.res.Configuration
import android.graphics.Paint
import android.graphics.Typeface
import com.appcontrol.pro.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode
import java.util.Locale

/**
 * VPN notification title-fit regression tests (v2.1.4 Worker C):
 * the persistent VPN notification's title and mode lines
 * (monitoring + Global VPN) must fit the standard collapsed
 * notification width without truncation, and the body lines +
 * actions must stay exactly as shipped.
 *
 * Width model: a 360 dp shade leaves ~280 dp for notification
 * title/content text after the small-icon column and paddings.
 * Titles render ~16 sp medium, content text ~14 sp. Widths are
 * measured with real font metrics (native graphics) at
 * font-scale 1.0 and 1.3.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class NotificationTitleFitTest {

    private val context get() = RuntimeEnvironment.getApplication()

    private fun measureDp(text: String, sp: Float, fontScale: Float): Float {
        val density = 2.625f
        val paint = Paint().apply {
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
                ?: Typeface.DEFAULT
            textSize = sp * density * fontScale
            isAntiAlias = true
        }
        return paint.measureText(text) / density
    }

    private fun assertFits(label: String, text: String, sp: Float, fontScale: Float) {
        val widthDp = measureDp(text, sp, fontScale)
        assertTrue(
            "$label must fit ${STANDARD_TEXT_WIDTH_DP}dp at fontScale " +
                "$fontScale without truncation: \"$text\" measured " +
                "${"%.1f".format(widthDp)}dp",
            widthDp <= STANDARD_TEXT_WIDTH_DP,
        )
    }

    @Test
    fun vpnTitleFitsStandardNotificationWidth() {
        val title = context.getString(R.string.v211_vpn_notif_title)
        // Jit, 9 Dec 2026: the old "Amar Security — Protection
        // on" truncated in the shade. Short title only; the
        // live island line rides the body (spec §12).
        assertEquals("Amar Security", title)
        assertFits("VPN notification title", title, TITLE_SP, 1.0f)
        assertFits("VPN notification title", title, TITLE_SP, 1.3f)
    }

    @Test
    fun monitoringAndGlobalVpnModeLinesFit() {
        val monitoring = context.getString(R.string.v211_notif_mode_monitoring)
        assertFits("monitoring mode line", monitoring, CONTENT_SP, 1.0f)
        assertFits("monitoring mode line", monitoring, CONTENT_SP, 1.3f)

        val globalVpn = context.getString(
            R.string.v211_notif_mode_vpn_fmt, "Netherlands",
        )
        assertFits("Global VPN mode line", globalVpn, CONTENT_SP, 1.0f)
        assertFits("Global VPN mode line", globalVpn, CONTENT_SP, 1.3f)

        val connected = context.getString(
            R.string.vpnmode_notif_connected, "Netherlands", "185.220.101.4",
        )
        assertFits("Global VPN connected line", connected, CONTENT_SP, 1.0f)

        val locked = context.getString(
            R.string.vpnmode_notif_title_locked, "Netherlands",
        )
        assertFits("Global VPN locked line", locked, CONTENT_SP, 1.3f)
    }

    @Test
    fun bengaliMonitoringLineFits() {
        val config = Configuration(context.resources.configuration)
        config.setLocale(Locale("bn"))
        val bnContext = context.createConfigurationContext(config)
        val monitoring = bnContext.getString(R.string.v211_notif_mode_monitoring)
        assertFits("Bengali monitoring mode line", monitoring, CONTENT_SP, 1.3f)
        val title = bnContext.getString(R.string.v211_vpn_notif_title)
        assertFits("Bengali VPN notification title", title, TITLE_SP, 1.0f)
    }

    @Test
    fun islandCardTitlesFitShadeWidth() {
        // Jit, 9 Dec 2026: the live-line card title truncated
        // ("Photos · 🇺🇸 172.217.112.4 · …"). Card titles are
        // fitted (flag + destination + status, no app name) and
        // must measure within the shade text width.
        val strings = com.appcontrol.pro.v2.platform.AndroidLiveIslandStrings(context)
        fun live(ip: String, country: String?) =
            com.appcontrol.pro.v2.platform.LiveIslandContentBuilder.build(
                com.appcontrol.pro.v2.platform.LiveIslandUiState.Live(
                    displayed = com.appcontrol.pro.v2.platform.DestObservation(
                        destKey = com.appcontrol.pro.v2.platform.liveDestKey(null, ip),
                        host = null, ip = ip, countryCode = country,
                        appLabel = "Photos", packageName = "com.google.android.apps.photos",
                        verdict = com.appcontrol.pro.v2.platform.LiveVerdict.NORMAL,
                        lastSeenMs = 0L,
                    ),
                    idle = false, badge = null, blockedCount = 0,
                ),
                strings,
            )!!
        val photos = live("172.217.112.4", "US")
        assertEquals("🇺🇸 172.217.112.4 · Safe", photos.cardTitle)
        assertFits("live card title", photos.cardTitle, TITLE_SP, 1.0f)
        assertFits("live card title", photos.cardTitle, TITLE_SP, 1.3f)
        val v6 = live("2a02:6b8:23::225", "RU")
        assertFits("IPv6 card title", v6.cardTitle, TITLE_SP, 1.3f)
        assertTrue(v6.cardTitle.contains("Safe"))
    }

    @Test
    fun joinSeparatorsKeepTheirSpaces() {
        // Jit, 9 Dec 2026: unquoted resource whitespace is
        // trimmed by Android, gluing words ("locationandtrack").
        // The compiled values must keep their spaces (EN + BN).
        assertEquals(", ", context.getString(R.string.v214_join_comma))
        assertEquals(" and ", context.getString(R.string.v214_join_and))
        assertEquals(" and more", context.getString(R.string.v214_join_more))
        val config = Configuration(context.resources.configuration)
        config.setLocale(Locale("bn"))
        val bnContext = context.createConfigurationContext(config)
        assertEquals(", ", bnContext.getString(R.string.v214_join_comma))
        assertEquals(" এবং ", bnContext.getString(R.string.v214_join_and))
        assertEquals(" এবং আরও", bnContext.getString(R.string.v214_join_more))
    }

    @Test
    fun bodyLinesUnchanged() {
        // Jit, 9 Dec 2026: no checkmark clutter.
        assertEquals(
            "Monitoring, threat & browser protection on",
            context.getString(R.string.v211_notif_protections),
        )
        assertFalse(
            context.getString(R.string.v211_notif_protections).contains("✓"),
        )
        assertEquals(
            "Monitoring off · Threat protection on · Browser protection on",
            context.getString(R.string.v211_notif_protections_monitoring_off),
        )
        assertEquals(
            "No threats blocked yet",
            context.getString(R.string.v211_notif_threats_none),
        )
        assertEquals(
            "1 threat blocked",
            context.resources.getQuantityString(R.plurals.v211_notif_threats, 1, 1),
        )
        assertEquals(
            "3 threats blocked",
            context.resources.getQuantityString(R.plurals.v211_notif_threats, 3, 3),
        )
        // Each body line stays a single line (BigText joins three).
        for (res in listOf(
            R.string.v211_vpn_notif_title,
            R.string.v211_notif_mode_monitoring,
            R.string.v211_notif_protections,
            R.string.v211_notif_protections_monitoring_off,
            R.string.v211_notif_threats_none,
        )) {
            assertFalse(
                "notification line must stay single-line: ${context.getString(res)}",
                context.getString(res).contains('\n'),
            )
        }
    }

    @Test
    fun actionsUnchanged() {
        assertEquals("Open", context.getString(R.string.v211_notif_open))
        assertEquals("Stop VPN", context.getString(R.string.vpnmode_notif_stop_vpn))
        assertEquals(
            "Stop monitoring",
            context.getString(R.string.v212_notif_stop_monitoring),
        )
    }

    private companion object {
        /** Text width left in a 360dp shade after icon + paddings. */
        const val STANDARD_TEXT_WIDTH_DP = 280f
        const val TITLE_SP = 16f
        const val CONTENT_SP = 14f
    }
}
