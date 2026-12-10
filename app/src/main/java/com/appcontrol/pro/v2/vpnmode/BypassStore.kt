package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Per-app Global VPN bypass list (split tunnel, v2.1.1).
 *
 * Bypassed apps are added to the VpnService disallowed list, so their
 * traffic skips the tunnel AND traffic inspection (Android design —
 * stated plainly in-app). Usage/battery/data monitoring still applies.
 * The list is user-confirmed per app, never silent.
 */
class BypassStore private constructor(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _bypassed = MutableStateFlow(load())
    val bypassed: StateFlow<Set<String>> = _bypassed.asStateFlow()

    fun isBypassed(packageName: String): Boolean = packageName in _bypassed.value

    /** Adds/removes one app; returns the new set. */
    fun setBypassed(packageName: String, bypass: Boolean): Set<String> {
        val next = if (bypass) _bypassed.value + packageName else _bypassed.value - packageName
        persist(next)
        return next
    }

    private fun persist(packages: Set<String>) {
        _bypassed.value = packages
        runCatching {
            prefs.edit().putStringSet(KEY_PACKAGES, packages).apply()
        }
    }

    private fun load(): Set<String> =
        runCatching { prefs.getStringSet(KEY_PACKAGES, emptySet())?.toSet() }
            .getOrNull() ?: emptySet()

    companion object {
        const val PREFS_NAME = "vpn_bypass"
        const val KEY_PACKAGES = "bypass_packages"

        @Volatile
        private var instance: BypassStore? = null

        fun get(context: Context): BypassStore =
            instance ?: synchronized(this) {
                instance ?: BypassStore(context.applicationContext).also { instance = it }
            }

        /** Pure toggle helper (unit-tested). */
        fun toggled(current: Set<String>, packageName: String, bypass: Boolean): Set<String> =
            if (bypass) current + packageName else current - packageName
    }
}
