package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import android.provider.Settings
import java.util.UUID

/**
 * Keep the selected country, but never automatically restore a Global VPN
 * session across device reboots. A sticky service may recover during the same
 * boot only if the user explicitly started an active session.
 */
object DesiredEgress {
    const val PREFS_NAME: String = "vpnmode_desired"
    const val KEY_ACTIVE: String = "active"
    const val KEY_COUNTRY: String = "country"
    private const val KEY_ACTIVE_BOOT = "active_boot"
    private const val KEY_ACTIVE_PROCESS = "active_process"
    private const val UNKNOWN_BOOT = -1

    // Some devices cannot report BOOT_COUNT. In that case recover only while
    // this process is still alive, never from an older process's preference.
    private val processToken: String = UUID.randomUUID().toString()

    fun save(context: Context, selection: EgressSelection, active: Boolean) {
        val country = (selection as? EgressSelection.Country)?.countryCode
        val armed = active && country != null
        val edit = preferences(context).edit()
            .putBoolean(KEY_ACTIVE, armed)
            .putString(KEY_COUNTRY, country.orEmpty())
            .remove(KEY_ACTIVE_BOOT)
            .remove(KEY_ACTIVE_PROCESS)
        if (armed) {
            val boot = bootCount(context)
            if (boot >= 0) edit.putInt(KEY_ACTIVE_BOOT, boot)
            else edit.putString(KEY_ACTIVE_PROCESS, processToken)
        }
        edit.apply()
    }

    fun activeCountry(context: Context): String? {
        val prefs = preferences(context)
        if (!prefs.getBoolean(KEY_ACTIVE, false)) return null
        val savedBoot = prefs.getInt(KEY_ACTIVE_BOOT, UNKNOWN_BOOT)
        val canRestore = if (savedBoot >= 0) {
            savedBoot == bootCount(context)
        } else {
            prefs.getString(KEY_ACTIVE_PROCESS, null) == processToken
        }
        return if (canRestore) countryFrom(prefs.getString(KEY_COUNTRY, null)) else null
    }

    fun selectedCountry(context: Context): String? =
        countryFrom(preferences(context).getString(KEY_COUNTRY, null))

    private fun preferences(context: Context) = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun countryFrom(raw: String?): String? = raw?.takeIf { it.length == 2 }

    private fun bootCount(context: Context): Int = runCatching {
        Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, UNKNOWN_BOOT)
    }.getOrDefault(UNKNOWN_BOOT)
}
