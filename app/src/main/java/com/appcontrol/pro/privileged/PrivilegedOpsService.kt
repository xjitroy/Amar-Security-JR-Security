package com.appcontrol.pro.privileged

import android.os.Process
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * Shizuku UserService executing ONLY allowlisted typed op codes with ProcessBuilder arg arrays.
 * No arbitrary shell, no `sh -c`, no string concatenation of user input.
 *
 * v2 additions (contracts.md §1): Private DNS via `/system/bin/settings`,
 * GET_USAGE_STATS grant, role-holder reads, and best-effort device-admin
 * removal via `/system/bin/cmd`. Validation for the new ops is strict
 * (exact arg shapes); v1 ops keep their subcommand checks plus a
 * shell-metacharacter rejection as defense-in-depth.
 *
 * Output handling (v1 audit B14): streams are always drained to EOF so the
 * child never blocks on a full pipe; only the stored string is capped
 * (512 KB normally, 4 MB for dumpsys) with an explicit truncation marker.
 */
class PrivilegedOpsService : IPrivilegedOps.Stub() {

    override fun getUid(): Int = Process.myUid()

    override fun destroy() {
        exitProcess(0)
    }

    override fun executeTypedOp(opCode: String?, args: Array<out String>?, timeoutMs: Long): String {
        val op = opCode?.trim().orEmpty()
        val argList = args?.toList().orEmpty()
        val maxTimeout = if (op == "DUMP_SYS_SERVICE") MAX_DUMPSYS_TIMEOUT_MS else MAX_TIMEOUT_MS
        val boundedTimeout = timeoutMs.coerceIn(1_000L, maxTimeout)

        val validationError = Companion.validateCommand(op, argList)
        if (validationError != null) {
            return formatResult(-1, "", validationError, false)
        }

        val binary = Companion.resolveBinary(op)
            ?: return formatResult(-1, "", "Unknown opCode: $op", false)

        val outputCap = if (op == "DUMP_SYS_SERVICE") MAX_DUMPSYS_OUTPUT_BYTES else MAX_OUTPUT_BYTES
        val cmd = mutableListOf(binary).apply { addAll(argList) }
        return try {
            val process = ProcessBuilder(cmd)
                .redirectErrorStream(false)
                .start()

            val stdoutStream = BoundedDrain(outputCap)
            val stderrStream = BoundedDrain(outputCap)
            val tOut = Thread { stdoutStream.drain(process.inputStream) }
            val tErr = Thread { stderrStream.drain(process.errorStream) }
            tOut.start()
            tErr.start()

            val finished = process.waitFor(boundedTimeout, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
            }
            tOut.join(500)
            tErr.join(500)

            val code = if (finished) process.exitValue() else -1
            formatResult(
                code,
                stdoutStream.text(),
                stderrStream.text(),
                !finished,
            )
        } catch (t: Throwable) {
            formatResult(-1, "", t.message ?: "Execution failed", false)
        }
    }

    /**
     * Drains a stream fully (never blocks the child on a full pipe) while
     * storing at most [maxBytes]; overflow is discarded and reported with a
     * trailing marker so parsers know the output was truncated.
     */
    private class BoundedDrain(private val maxBytes: Int) {
        private val stored = ByteArrayOutputStream()
        @Volatile private var truncated = false

        fun drain(input: InputStream) {
            val buf = ByteArray(8192)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                val room = maxBytes - stored.size()
                if (room > 0) {
                    stored.write(buf, 0, minOf(read, room))
                    if (read > room) truncated = true
                } else {
                    truncated = true
                }
            }
        }

        fun text(): String {
            val body = stored.toString(Charsets.UTF_8.name())
            return if (truncated) body + "\n[output truncated]" else body
        }
    }

    private fun formatResult(exitCode: Int, stdout: String, stderr: String, timedOut: Boolean): String {
        return JSONObject().apply {
            put("exit_code", exitCode)
            put("stdout", stdout)
            put("stderr", stderr)
            put("timed_out", timedOut)
        }.toString()
    }

    companion object {
        private const val MAX_OUTPUT_BYTES = 512 * 1024
        private const val MAX_DUMPSYS_OUTPUT_BYTES = 4 * 1024 * 1024
        private const val MAX_TIMEOUT_MS = 20_000L
        private const val MAX_DUMPSYS_TIMEOUT_MS = 30_000L

        private val ALLOWED_DUMPSYS_SERVICES = setOf(
            "batterystats",
            "procstats",
            "meminfo",
            "cpuinfo",
            "jobscheduler",
            "alarm",
            "netstats",
            "appops",
            "activity",
            "package",
            "netpolicy",
            "battery",
            // v2 additions: notification importance fallback, standby-bucket
            // cross-check, deviceidle whitelist cross-check.
            "notification",
            "usagestats",
            "deviceidle",
            "connectivity",
        )

        private val PRIVATE_DNS_KEYS = setOf("private_dns_mode", "private_dns_specifier")
        private val PRIVATE_DNS_MODES = setOf("hostname", "opportunistic", "off")
        private val HOSTNAME_REGEX =
            Regex("^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$")
        private val ROLE_REGEX = Regex("^android\\.app\\.role\\.[A-Z_]+$")
        private val COMPONENT_REGEX =
            Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+/\\.?[a-zA-Z][a-zA-Z0-9_.$]*$")

        // ProcessBuilder arg arrays already prevent shell interpretation;
        // rejecting metacharacters is cheap defense-in-depth. Legitimate
        // args (hostnames, "+com.example", component names) never need them.
        private val SHELL_METACHARS = setOf(';', '&', '|', '`', '$', '<', '>')

        fun resolveBinary(op: String): String? = when (op) {
            "PROBE_CAPABILITIES",
            "READ_APP_OPS",
            "SET_APP_OP_MODE",
            "READ_DEVICE_IDLE_WHITELIST",
            "SET_DEVICE_IDLE_WHITELIST",
            "READ_NET_POLICY",
            "SET_NET_POLICY_UID",
            // v2 additions (contracts.md §1)
            "SET_USAGE_STATS_OP",
            "READ_ROLE_HOLDERS",
            "REMOVE_ACTIVE_ADMIN" -> "/system/bin/cmd"

            "READ_STANDBY_BUCKET",
            "SET_STANDBY_BUCKET",
            "FORCE_STOP_PACKAGE" -> "/system/bin/am"

            "GRANT_RUNTIME_PERMISSION",
            "REVOKE_RUNTIME_PERMISSION",
            "READ_PACKAGE_LIST",
            "SET_PACKAGE_ENABLED_STATE",
            "UNINSTALL_PACKAGE_FOR_USER",
            "INSTALL_EXISTING_PACKAGE_FOR_USER",
            "CLEAR_PACKAGE_DATA",
            // v2.1.4 Danger Mode: app-links link handling.
            "APP_LINKS" -> "/system/bin/pm"

            // v2 additions (contracts.md §1)
            "READ_PRIVATE_DNS",
            "SET_PRIVATE_DNS",
            // v2.1.4 Danger Mode: accessibility / notification
            // listener service bindings (secure settings).
            "SET_ACCESSIBILITY_SERVICES",
            "SET_NOTIFICATION_LISTENERS" -> "/system/bin/settings"

            "DUMP_SYS_SERVICE" -> "/system/bin/dumpsys"
            else -> null
        }

        fun validateCommand(op: String, args: List<String>): String? {
            if (args.isEmpty()) return "Empty argument array"
            if (args.any { arg ->
                    arg.contains('\u0000') || arg.contains('\n') || arg.contains('\r') ||
                        arg.any { it in SHELL_METACHARS }
                }
            ) {
                return "Control or shell metacharacters disallowed in arguments"
            }
            return when (op) {
                "READ_APP_OPS", "SET_APP_OP_MODE" ->
                    if (args[0] == "appops") null else "Expected cmd subcommand 'appops'"
                "READ_DEVICE_IDLE_WHITELIST", "SET_DEVICE_IDLE_WHITELIST" ->
                    if (args[0] == "deviceidle") null else "Expected cmd subcommand 'deviceidle'"
                "READ_NET_POLICY", "SET_NET_POLICY_UID" ->
                    if (args[0] == "netpolicy") null else "Expected cmd subcommand 'netpolicy'"
                "READ_STANDBY_BUCKET" ->
                    if (args[0] == "get-standby-bucket") null else "Expected am subcommand 'get-standby-bucket'"
                "SET_STANDBY_BUCKET" ->
                    if (args[0] == "set-standby-bucket") null else "Expected am subcommand 'set-standby-bucket'"
                "FORCE_STOP_PACKAGE" ->
                    if (args[0] == "force-stop") null else "Expected am subcommand 'force-stop'"
                "GRANT_RUNTIME_PERMISSION" ->
                    if (args[0] == "grant") null else "Expected pm subcommand 'grant'"
                "REVOKE_RUNTIME_PERMISSION" ->
                    if (args[0] == "revoke") null else "Expected pm subcommand 'revoke'"
                "READ_PACKAGE_LIST" ->
                    if (args[0] == "list") null else "Expected pm subcommand 'list'"
                "SET_PACKAGE_ENABLED_STATE" ->
                    if (args[0] in setOf("enable", "disable-user")) null else "Expected pm enable/disable-user"
                "UNINSTALL_PACKAGE_FOR_USER" ->
                    if (args[0] == "uninstall") null else "Expected pm uninstall"
                "INSTALL_EXISTING_PACKAGE_FOR_USER" ->
                    if (args[0] == "install-existing") null else "Expected pm install-existing"
                "CLEAR_PACKAGE_DATA" ->
                    if (args[0] == "clear") null else "Expected pm clear"
                "DUMP_SYS_SERVICE" ->
                    if (args[0] in ALLOWED_DUMPSYS_SERVICES) null else "Dumpsys service not allowlisted: ${args[0]}"
                "PROBE_CAPABILITIES" ->
                    if (args[0] in setOf("appops", "deviceidle", "netpolicy")) null else "Invalid probe subcommand"

                // --- v2 additions: strict arg-shape validation ---
                "READ_PRIVATE_DNS" -> validateReadPrivateDns(args)
                "SET_PRIVATE_DNS" -> validateSetPrivateDns(args)
                "SET_USAGE_STATS_OP" -> validateUsageStatsOp(args)
                "READ_ROLE_HOLDERS" -> validateRoleHolders(args)
                "REMOVE_ACTIVE_ADMIN" -> validateRemoveActiveAdmin(args)
                "APP_LINKS" -> validateAppLinks(args)
                "SET_ACCESSIBILITY_SERVICES" -> validateSecureComponentList(
                    args,
                    listKey = "enabled_accessibility_services",
                    flagKey = "accessibility_enabled",
                )
                "SET_NOTIFICATION_LISTENERS" -> validateSecureComponentList(
                    args,
                    listKey = "enabled_notification_listeners",
                    flagKey = null,
                )

                else -> "Disallowed opCode: $op"
            }
        }

        /** `settings get global private_dns_mode|private_dns_specifier` — nothing else. */
        private fun validateReadPrivateDns(args: List<String>): String? {
            if (args.size != 3) return "READ_PRIVATE_DNS expects exactly: get global <key>"
            if (args[0] != "get") return "Expected settings subcommand 'get'"
            if (args[1] != "global") return "Expected settings namespace 'global'"
            if (args[2] !in PRIVATE_DNS_KEYS) return "Settings key not allowlisted: ${args[2]}"
            return null
        }

        /**
         * `settings put global private_dns_mode <hostname|opportunistic|off>`,
         * `settings put global private_dns_specifier <hostname>`, or
         * `settings delete global private_dns_specifier` — nothing else.
         * The specifier hostname is validated here as well as in the gateway:
         * strict Private DNS has no plaintext fallback, so a malformed
         * hostname must never reach the settings provider.
         */
        private fun validateSetPrivateDns(args: List<String>): String? {
            return when (args.getOrNull(0)) {
                "put" -> {
                    if (args.size != 4) return "SET_PRIVATE_DNS put expects exactly: put global <key> <value>"
                    if (args[1] != "global") return "Expected settings namespace 'global'"
                    when (args[2]) {
                        "private_dns_mode" ->
                            if (args[3] in PRIVATE_DNS_MODES) null
                            else "Invalid private_dns_mode: ${args[3]}"
                        "private_dns_specifier" ->
                            if (isValidSpecifierHostname(args[3])) null
                            else "Invalid private_dns_specifier hostname"
                        else -> "Settings key not allowlisted: ${args[2]}"
                    }
                }
                "delete" -> {
                    if (args.size != 3) return "SET_PRIVATE_DNS delete expects exactly: delete global <key>"
                    if (args[1] != "global") return "Expected settings namespace 'global'"
                    if (args[2] != "private_dns_specifier") {
                        "Only private_dns_specifier may be deleted"
                    } else null
                }
                else -> "Expected settings subcommand 'put' or 'delete'"
            }
        }

        /**
         * LDH hostname with at least two labels and no IP literal — mirrors
         * the gateway validator so a bad specifier is rejected at both layers.
         */
        private fun isValidSpecifierHostname(host: String): Boolean {
            if (host.length > 253 || host.contains(':')) return false
            if (!HOSTNAME_REGEX.matches(host)) return false
            val labels = host.split('.')
            if (labels.all { label -> label.isNotEmpty() && label.all { it.isDigit() } }) return false
            if (labels.last().all { it.isDigit() }) return false
            return true
        }

        /** `cmd appops set|get ... GET_USAGE_STATS ...` — usage-access grant for Amar itself. */
        private fun validateUsageStatsOp(args: List<String>): String? {
            if (args.getOrNull(0) != "appops") return "Expected cmd subcommand 'appops'"
            if (args.getOrNull(1) !in setOf("set", "get")) return "Expected appops 'set' or 'get'"
            if ("GET_USAGE_STATS" !in args) return "SET_USAGE_STATS_OP is restricted to GET_USAGE_STATS"
            if (args[1] == "set" && args.last() !in setOf("allow", "default")) {
                return "GET_USAGE_STATS may only be set to allow/default"
            }
            return null
        }

        /** `cmd role get-role-holders android.app.role.<ROLE>` — read-only. */
        private fun validateRoleHolders(args: List<String>): String? {
            if (args.size != 3) return "READ_ROLE_HOLDERS expects exactly: role get-role-holders <role>"
            if (args[0] != "role") return "Expected cmd subcommand 'role'"
            if (args[1] != "get-role-holders") return "Expected role subcommand 'get-role-holders'"
            if (!ROLE_REGEX.matches(args[2])) return "Invalid role name: ${args[2]}"
            return null
        }

        /**
         * `cmd device_policy remove-active-admin [--user <id>] <component>`.
         * Best-effort: the platform may refuse for device/profile owners;
         * callers must handle failure (starvation fallback / user guidance).
         */
        private fun validateRemoveActiveAdmin(args: List<String>): String? {
            if (args.getOrNull(0) != "device_policy") return "Expected cmd subcommand 'device_policy'"
            if (args.getOrNull(1) != "remove-active-admin") {
                return "Expected device_policy subcommand 'remove-active-admin'"
            }
            val component = args.last()
            if (!COMPONENT_REGEX.matches(component)) return "Invalid admin component: $component"
            return null
        }

        private val PACKAGE_REGEX =
            Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

        // Colon-separated flattened components ("pkg/.Service:pkg2/.Svc").
        private val COMPONENT_LIST_REGEX =
            Regex("^[a-zA-Z][a-zA-Z0-9_.$/:]*$")

        /**
         * Danger Mode app-links (v2.1.4): exactly one of
         *  - `pm set-app-links-allowed --user 0 --package <pkg> <true|false>`
         *  - `pm set-app-link --package <pkg> <always|never>` (legacy, API 30)
         *  - `pm get-app-link <pkg>` (legacy readback)
         */
        private fun validateAppLinks(args: List<String>): String? {
            return when (args.getOrNull(0)) {
                "set-app-links-allowed" -> {
                    if (args.size != 6) {
                        return "APP_LINKS set-app-links-allowed expects: " +
                            "set-app-links-allowed --user 0 --package <pkg> <true|false>"
                    }
                    if (args[1] != "--user" || args[2] != "0") {
                        return "APP_LINKS is restricted to user 0"
                    }
                    if (args[3] != "--package") return "Expected --package"
                    if (!PACKAGE_REGEX.matches(args[4])) {
                        return "Invalid package: ${args[4]}"
                    }
                    if (args[5] !in setOf("true", "false")) {
                        return "Invalid allowed value: ${args[5]}"
                    }
                    null
                }
                "set-app-link" -> {
                    if (args.size != 4) {
                        return "APP_LINKS set-app-link expects: " +
                            "set-app-link --package <pkg> <always|never>"
                    }
                    if (args[1] != "--package") return "Expected --package"
                    if (!PACKAGE_REGEX.matches(args[2])) {
                        return "Invalid package: ${args[2]}"
                    }
                    if (args[3] !in setOf("always", "never")) {
                        return "Invalid app-link state: ${args[3]}"
                    }
                    null
                }
                "get-app-link" -> {
                    if (args.size != 2) return "APP_LINKS get-app-link expects: get-app-link <pkg>"
                    if (!PACKAGE_REGEX.matches(args[1])) {
                        return "Invalid package: ${args[1]}"
                    }
                    null
                }
                else -> "APP_LINKS subcommand not allowlisted: ${args.getOrNull(0)}"
            }
        }

        /**
         * Danger Mode service bindings (v2.1.4): exactly
         * `settings put secure <listKey> <component-list-or-empty>`,
         * plus `settings put secure accessibility_enabled <0|1>`
         * for the accessibility op. Nothing else.
         */
        private fun validateSecureComponentList(
            args: List<String>,
            listKey: String,
            flagKey: String?,
        ): String? {
            if (args.size != 4) return "Expected exactly: put secure <key> <value>"
            if (args[0] != "put") return "Expected settings subcommand 'put'"
            if (args[1] != "secure") return "Expected settings namespace 'secure'"
            return when (args[2]) {
                listKey -> {
                    val value = args[3]
                    if (value.isEmpty()) return null
                    if (value.length > 8192) return "Component list too long"
                    if (!COMPONENT_LIST_REGEX.matches(value)) {
                        return "Invalid component list"
                    }
                    val components = value.split(':')
                    if (components.any { !COMPONENT_REGEX.matches(it) }) {
                        return "Invalid component in list"
                    }
                    null
                }
                flagKey -> {
                    if (args[3] !in setOf("0", "1")) {
                        return "Invalid $flagKey value: ${args[3]}"
                    }
                    null
                }
                else -> "Settings key not allowlisted: ${args[2]}"
            }
        }
    }
}
