package com.appcontrol.pro

import com.appcontrol.pro.privileged.PrivilegedOpsService
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class Batch3UnitTest {
    @Test
    fun batch3TypedOpsValidateClearFreezeAndNetPolicy() {
        assertNull(PrivilegedOpsService.validateCommand("CLEAR_PACKAGE_DATA", listOf("clear", "--user", "0", "com.example.app")))
        assertNull(PrivilegedOpsService.validateCommand("SET_PACKAGE_ENABLED_STATE", listOf("disable-user", "--user", "0", "com.example.app")))
        assertNull(PrivilegedOpsService.validateCommand("SET_NET_POLICY_UID", listOf("netpolicy", "add", "restrict-background-blacklist", "10123")))
        assertNotNull(PrivilegedOpsService.validateCommand("CLEAR_PACKAGE_DATA", listOf("rm", "-rf", "/data")))
    }
}
