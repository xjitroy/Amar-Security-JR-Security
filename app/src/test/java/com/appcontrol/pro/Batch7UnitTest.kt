package com.appcontrol.pro

import com.appcontrol.pro.privileged.ShizukuLauncher
import com.appcontrol.pro.ui.screens.SplashSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs

class Batch7UnitTest {
    @Test
    fun shizukuPlayStoreLinksMatchOfficialPackage() {
        assertEquals("moe.shizuku.privileged.api", ShizukuLauncher.SHIZUKU_PACKAGE)
        assertEquals("market://details?id=moe.shizuku.privileged.api", ShizukuLauncher.PLAY_STORE_MARKET_URI)
        assertEquals(
            "https://play.google.com/store/apps/details?id=moe.shizuku.privileged.api",
            ShizukuLauncher.PLAY_STORE_HTTPS_URI,
        )
    }

    @Test
    fun splashSpecRespectsGentleAnglesLowShineAndDurationCap() {
        assertTrue(SplashSpec.TOTAL_DURATION_MS <= 1200L)
        assertTrue(SplashSpec.INITIAL_ROTATION_X in 1f..6f)
        assertTrue(abs(SplashSpec.INITIAL_ROTATION_Y) in 1f..5f)
        assertTrue(SplashSpec.SHINE_MAX_ALPHA in 0.05f..0.25f)
    }
}
