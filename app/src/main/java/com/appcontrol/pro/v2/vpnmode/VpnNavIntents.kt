package com.appcontrol.pro.v2.vpnmode

/**
 * Intent extras used by VPN notification taps to deep-link into the
 * Network Monitoring screen (screenshot-06 behavior: "Notification থেকে
 * Network Monitoring পেজ খোলার ব্যবস্থা").
 *
 * MainActivity (coordinator-owned) must read [EXTRA_OPEN_SCREEN] in
 * onCreate/onNewIntent and route:
 *  - [SCREEN_NETWORK_TRACKING] → V2Route.TRACKING (tracking tab)
 *  - [SCREEN_VPN_MODE] → V2Route.TRACKING with VPN mode selected
 *    (TrackingViewModel.onSelectMode(VpnMode.VPN) or equivalent)
 */
object VpnNavIntents {
    const val EXTRA_OPEN_SCREEN: String = "com.appcontrol.pro.extra.OPEN_SCREEN"
    const val SCREEN_NETWORK_TRACKING: String = "network_tracking"
    const val SCREEN_VPN_MODE: String = "vpn_mode"
}
