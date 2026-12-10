package com.appcontrol.pro

import android.app.Application
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.platform.NotificationChannels

class AmarSecurityApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AppGraph.init(this)
        // v2.1.2 (Finding 1): create every notification channel up
        // front, before the POST_NOTIFICATIONS request, so system
        // notification settings already list the real channels.
        runCatching { NotificationChannels.ensureAll(this) }
    }
}
