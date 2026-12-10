package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import com.appcontrol.pro.jni.NativeBridge
import com.appcontrol.pro.v2.network.TrackingController
import com.appcontrol.pro.v2.network.parseGeoipCountry
import org.json.JSONObject

/**
 * Access to the bundled offline GeoIP table (same asset/JNI the
 * tracking feature uses) for VPN country verification. Init is
 * idempotent and shared; [TrackingController] performs the same init
 * when tracking starts first.
 */
object VpnGeoIp {

    @Volatile
    private var initAttempted: Boolean = false

    @Volatile
    var ready: Boolean = false
        private set

    fun ensureInit(context: Context) {
        if (initAttempted) return
        synchronized(this) {
            if (initAttempted) return
            initAttempted = true
            ready = runCatching {
                val bytes = context.applicationContext.assets
                    .open(TrackingController.GEOIP_ASSET).use { it.readBytes() }
                JSONObject(NativeBridge.nativeGeoipInit(bytes)).optBoolean("ok", false)
            }.getOrDefault(false)
        }
    }

    /** ISO country for [ip], or null when GeoIP does not know it. */
    fun countryOf(ip: String): String? =
        runCatching { parseGeoipCountry(NativeBridge.nativeGeoipCountry(ip)) }.getOrNull()
}
