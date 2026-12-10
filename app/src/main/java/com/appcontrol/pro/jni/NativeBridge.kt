package com.appcontrol.pro.jni

/**
 * Coarse-grained JNI bridge to the Rust core library (`libacp_jni.so`).
 * All complex DTOs cross the FFI boundary as JSON strings; panics are caught in Rust.
 */
object NativeBridge {
    init {
        System.loadLibrary("acp_jni")
    }

    external fun nativeSmokeTest(): String
    external fun nativeCrateVersions(): String
    external fun nativeInitDb(dbPath: String): String
    external fun nativeClassifyAndStoreInventory(requestJson: String): String
    external fun nativeQueryInventory(queryJson: String): String
    external fun nativePlanPolicy(requestJson: String): String
    external fun nativeBeginTransaction(requestJson: String): String
    external fun nativeBuildShellOp(requestJson: String): String
    external fun nativeParseBgReadback(requestJson: String): String
    external fun nativeRecordTransactionItem(requestJson: String): String
    external fun nativeFinishTransaction(requestJson: String): String
    external fun nativePlanUndo(requestJson: String): String
    external fun nativeListJournals(limit: Int): String
    external fun nativeSaveCapabilities(capsJson: String): String
    external fun nativeGetCapabilities(deviceFingerprint: String, userId: Int): String
    external fun nativeSetUserOverride(requestJson: String): String
    external fun nativePlanPowerSaver(requestJson: String): String
    external fun nativeParsePowerDiagnostics(requestJson: String): String
    external fun nativeCompareIdleWindows(requestJson: String): String
    external fun nativeSavePowerProfile(profileJson: String, updatedAtMs: Long): String
    external fun nativeListPowerProfiles(): String
    external fun nativePlanPermissionAction(requestJson: String): String
    external fun nativePlanAppManagerAction(requestJson: String): String
    external fun nativeInspectApkFiles(pathsJson: String): String
    external fun nativeBuildNetPolicyOp(requestJson: String): String
    external fun nativeParseAllAppOps(stdout: String): String
    external fun nativeStartVpnEngine(tunFd: Int, callbackObj: Any): String
    external fun nativeStopVpnEngine(): String
    external fun nativeVpnStatus(): String

    /**
     * v2 network tracking: drains aggregated flows as a bare JSON array of
     * `{uid, host, ip, protocol, tx, rx, first_ms, last_ms}` objects
     * (uid -1 = unknown owner, host null = no DNS correlation) and clears
     * the engine aggregator. Returns "[]" when the engine is not running.
     */
    external fun nativeDrainFlows(): String

    /**
     * v2.1 unified engine egress: [socksPort] > 0 routes inspected
     * flows through the tunnel's local SOCKS5 proxy (127.0.0.1:port);
     * 0 restores direct Network Monitoring egress. Existing flows are
     * reset so apps reconnect on the new path.
     */
    external fun nativeSetEgress(socksPort: Int): String

    /**
     * v2.1 destination firewall policy. Request JSON:
     * `{enforce, blockDomains[], blockIps[], allowDomains[], allowIps[],
     * userBlockDomains[], userBlockIps[]}`. User allow wins over every
     * block; threat matches block only when enforce is true, otherwise
     * they flag flows for the dashboard.
     */
    external fun nativeSetDestinationPolicy(policyJson: String): String

    /**
     * v2.1: all offline-DB destination indicators for the firewall
     * policy: `{"ok":true,"domains":[…],"ips":[…]}`.
     */
    external fun nativeOfflineDestinationIndicators(): String

    /**
     * v2 GeoIP: loads the bundled `assets/geoip_country.bin.deflate` bytes.
     * Returns the standard envelope with `{release, v4Count, v6Count}`.
     */
    external fun nativeGeoipInit(assetBytes: ByteArray): String

    /**
     * v2 GeoIP: bare JSON `{"country":"CN"}` or `{"country":null}` for
     * unknown/private space or before [nativeGeoipInit] succeeded.
     */
    external fun nativeGeoipCountry(ip: String): String
    external fun nativeUpsertFirewallRule(ruleJson: String): String
    external fun nativeDeleteFirewallRule(ruleId: String): String
    external fun nativeListFirewallRules(): String
    external fun nativePurgeOldMetadata(olderThanMs: Long): String
    external fun nativeRunSecurityScan(requestJson: String): String
    external fun nativeCreateSnapshot(requestJson: String): String
    external fun nativeListSnapshots(limit: Int): String
    external fun nativeDiffSnapshots(beforeId: String, afterId: String): String
    external fun nativeExportRedactedBackup(exportedAtMs: Long): String
    external fun nativeImportRedactedBackup(rawJson: String): String
    external fun nativeSaveAutomationRule(ruleJson: String): String
    external fun nativeListAutomationRules(): String
    external fun nativeDeleteAutomationRule(ruleId: String): String
    external fun nativeEvaluateAutomation(ctxJson: String): String

    /**
     * v2.1 offline malware detection: loads the DB pack in [packDir]
     * (manifest.json + rules.yar + hashes.bin + indicators.json).
     * Returns `{"ok":true,"version":…,"builtMs":…,"counts":{…},"engineAvailable":…}`
     * or `{"ok":false,"error":…}`.
     */
    external fun nativeOfflineInit(packDir: String): String

    /**
     * v2.1 offline scan. Request:
     * `{"targets":[{"package":"…","paths":["…"],"sha256":"…","certSha256":"…","certSha1":"…"}],"timeoutMs":2000}`
     * (timeoutMs = per-target budget; 0/absent = engine default).
     * Returns `{"ok":true,"verdicts":[…]}` or `{"ok":false,"error":…}`.
     */
    external fun nativeOfflineScan(requestJson: String): String

    /**
     * v2.1 destination check. Request: `{"host":"…","ip":"…"}` (host may be null).
     * Returns `{"ok":true,"matches":[…]}` or `{"ok":false,"error":…}`.
     */
    external fun nativeOfflineMatchDestination(requestJson: String): String

    /**
     * v2.1 pack info: `{"ok":true,"version":…,"counts":{…},…}` or
     * `{"ok":false,"error":…}` before [nativeOfflineInit] succeeded.
     */
    external fun nativeOfflineInfo(): String
}
