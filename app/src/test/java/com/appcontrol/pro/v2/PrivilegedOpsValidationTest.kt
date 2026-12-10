package com.appcontrol.pro.v2

import com.appcontrol.pro.privileged.PrivilegedOpsService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Allowlist contract tests for the v2 op codes (contracts.md §1).
 * Exercises only the pure companion validation — no Binder, no processes.
 */
class PrivilegedOpsValidationTest {

    private fun validate(op: String, vararg args: String): String? =
        PrivilegedOpsService.validateCommand(op, args.toList())

    @Test
    fun newOpCodesResolveToExpectedBinaries() {
        assertEquals("/system/bin/settings", PrivilegedOpsService.resolveBinary("READ_PRIVATE_DNS"))
        assertEquals("/system/bin/settings", PrivilegedOpsService.resolveBinary("SET_PRIVATE_DNS"))
        assertEquals("/system/bin/cmd", PrivilegedOpsService.resolveBinary("SET_USAGE_STATS_OP"))
        assertEquals("/system/bin/cmd", PrivilegedOpsService.resolveBinary("READ_ROLE_HOLDERS"))
        assertEquals("/system/bin/cmd", PrivilegedOpsService.resolveBinary("REMOVE_ACTIVE_ADMIN"))
        assertNull(PrivilegedOpsService.resolveBinary("ARBITRARY_SHELL"))
    }

    @Test
    fun readPrivateDnsAcceptsOnlyExactShapes() {
        assertNull(validate("READ_PRIVATE_DNS", "get", "global", "private_dns_mode"))
        assertNull(validate("READ_PRIVATE_DNS", "get", "global", "private_dns_specifier"))
        assertNotNull(validate("READ_PRIVATE_DNS", "put", "global", "private_dns_mode"))
        assertNotNull(validate("READ_PRIVATE_DNS", "get", "secure", "private_dns_mode"))
        assertNotNull(validate("READ_PRIVATE_DNS", "get", "global", "wifi_on"))
        assertNotNull(validate("READ_PRIVATE_DNS", "get", "global"))
    }

    @Test
    fun setPrivateDnsModeValuesRestricted() {
        assertNull(validate("SET_PRIVATE_DNS", "put", "global", "private_dns_mode", "hostname"))
        assertNull(validate("SET_PRIVATE_DNS", "put", "global", "private_dns_mode", "opportunistic"))
        assertNull(validate("SET_PRIVATE_DNS", "put", "global", "private_dns_mode", "off"))
        assertNotNull(validate("SET_PRIVATE_DNS", "put", "global", "private_dns_mode", "sometimes"))
    }

    @Test
    fun setPrivateDnsSpecifierRequiresHostname() {
        assertNull(
            validate("SET_PRIVATE_DNS", "put", "global", "private_dns_specifier", "dns.quad9.net"),
        )
        assertNotNull(
            validate("SET_PRIVATE_DNS", "put", "global", "private_dns_specifier", "1.1.1.1"),
        )
        assertNotNull(
            validate("SET_PRIVATE_DNS", "put", "global", "private_dns_specifier", "not a host"),
        )
        assertNotNull(
            validate("SET_PRIVATE_DNS", "put", "global", "private_dns_specifier", "localhost"),
        )
    }

    @Test
    fun setPrivateDnsDeleteOnlySpecifier() {
        assertNull(validate("SET_PRIVATE_DNS", "delete", "global", "private_dns_specifier"))
        assertNotNull(validate("SET_PRIVATE_DNS", "delete", "global", "private_dns_mode"))
        assertNotNull(validate("SET_PRIVATE_DNS", "delete", "global", "private_dns_specifier", "extra"))
    }

    @Test
    fun usageStatsOpRestrictedToGetUsageStats() {
        assertNull(
            validate(
                "SET_USAGE_STATS_OP",
                "appops", "set", "--user", "0", "com.appcontrol.pro", "GET_USAGE_STATS", "allow",
            ),
        )
        assertNull(
            validate(
                "SET_USAGE_STATS_OP",
                "appops", "get", "--user", "0", "com.appcontrol.pro", "GET_USAGE_STATS",
            ),
        )
        assertNotNull(
            validate(
                "SET_USAGE_STATS_OP",
                "appops", "set", "--user", "0", "com.appcontrol.pro", "POST_NOTIFICATION", "allow",
            ),
        )
        assertNotNull(
            validate(
                "SET_USAGE_STATS_OP",
                "appops", "set", "--user", "0", "com.appcontrol.pro", "GET_USAGE_STATS", "ignore",
            ),
        )
    }

    @Test
    fun roleHoldersReadOnlyExactShape() {
        assertNull(validate("READ_ROLE_HOLDERS", "role", "get-role-holders", "android.app.role.HOME"))
        assertNull(validate("READ_ROLE_HOLDERS", "role", "get-role-holders", "android.app.role.DIALER"))
        assertNotNull(validate("READ_ROLE_HOLDERS", "role", "add-role-holder", "android.app.role.HOME"))
        assertNotNull(validate("READ_ROLE_HOLDERS", "role", "get-role-holders", "HOME"))
        assertNotNull(validate("READ_ROLE_HOLDERS", "role", "get-role-holders"))
    }

    @Test
    fun removeActiveAdminRequiresComponent() {
        assertNull(
            validate(
                "REMOVE_ACTIVE_ADMIN",
                "device_policy", "remove-active-admin",
                "com.example.mdm/com.example.mdm.AdminReceiver",
            ),
        )
        assertNull(
            validate(
                "REMOVE_ACTIVE_ADMIN",
                "device_policy", "remove-active-admin", "--user", "0",
                "com.example.mdm/.AdminReceiver",
            ),
        )
        assertNotNull(
            validate("REMOVE_ACTIVE_ADMIN", "device_policy", "remove-active-admin", "not-a-component"),
        )
        assertNotNull(
            validate("REMOVE_ACTIVE_ADMIN", "device_policy", "set-active-admin", "com.example.mdm/.Admin"),
        )
    }

    @Test
    fun shellMetacharactersRejectedEverywhere() {
        assertNotNull(validate("SET_APP_OP_MODE", "appops", "set", "com.example;rm", "POST_NOTIFICATION", "ignore"))
        assertNotNull(validate("SET_PRIVATE_DNS", "put", "global", "private_dns_specifier", "dns.example.com;id"))
        assertNotNull(validate("READ_PACKAGE_LIST", "list", "packages", "com.example|cat"))
        assertNotNull(validate("FORCE_STOP_PACKAGE", "force-stop", "com.example`id`"))
    }

    @Test
    fun legitimateSpecialArgsStillPass() {
        // Deviceidle +/- prefixes and component slashes must not be rejected.
        assertNull(validate("SET_DEVICE_IDLE_WHITELIST", "deviceidle", "whitelist", "+com.example.chat"))
        assertNull(validate("SET_DEVICE_IDLE_WHITELIST", "deviceidle", "whitelist", "-com.example.chat"))
        assertNull(validate("SET_APP_OP_MODE", "appops", "set", "--uid", "com.example.chat", "POST_NOTIFICATION", "ignore"))
    }

    @Test
    fun v1OpsStillValidated() {
        assertNull(validate("READ_APP_OPS", "appops", "get", "--user", "0", "com.example", "POST_NOTIFICATION"))
        assertNotNull(validate("READ_APP_OPS", "deviceidle", "whitelist"))
        assertNull(validate("DUMP_SYS_SERVICE", "notification"))
        assertNull(validate("DUMP_SYS_SERVICE", "usagestats"))
        assertNotNull(validate("DUMP_SYS_SERVICE", "window"))
        assertNotNull(validate("UNKNOWN_OP", "anything"))
        assertNotNull(validate("READ_APP_OPS"))
    }
}
