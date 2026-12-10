package com.appcontrol.pro.v2.vpnmode

/**
 * JNI surface for libamar_ovpn.so (OpenVPN3 core + Amar bridge).
 * [nativeStart] blocks until the session ends and must run on a
 * background thread; callbacks land on the callback object passed in
 * (OvpnBridgeCallback implements the ovpn* methods — see
 * native-spike/amar_ovpn_bridge.cpp for the exact signatures).
 */
object OpenVpnNative {

    @Volatile
    var available: Boolean = false
        private set

    @Volatile
    var loadError: String? = null
        private set

    init {
        runCatching { System.loadLibrary("amar_ovpn") }
            .onSuccess { available = true }
            .onFailure { loadError = it.message }
    }

    external fun nativeStart(
        config: String,
        username: String?,
        password: String?,
        callback: Any,
    ): String

    external fun nativeStop()

    external fun nativeStats(): String

    external fun nativeVersion(): String
}
