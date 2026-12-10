// Amar Security offline malware-detection rules
// Pack version: 2026.12.08-2
//
// Composition: Amar heuristic rules (amar-rules.yar, dex module)
// + Échap stalkerware rules (CC BY 4.0; see NOTICES.txt).
// ESET Research malware-ioc contributes NO YARA rules: all 23
// upstream .yar files target Windows/Linux and none is
// Android/DEX-relevant (see eset-curation.md). ESET contributes
// Android-family hashes and network IOCs instead.
// Every rule carries meta: source, severity, description.

// Amar Security v2.1 — Amar heuristic Android YARA rules (yara-x 1.25, dex module)
// Scan targets: classes*.dex entries (dex-gated rules), AndroidManifest.xml bytes,
// whole-APK bytes (EICAR + any non-gated rule). Dex-gated rules fire on DEX-entry
// scans; the whole-APK ZIP container is not a DEX, so dex.is_dex is false there by
// design — cross-file permission evidence stays with the Kotlin heuristic layer.
//
// FALSE-POSITIVE DISCIPLINE (binding): no rule fires on a single common string.
// Every rule combines >=3 independent signals (loader+network, receiver+abort+PDU,
// accessibility+window-content+overlay, exfil-endpoint+location+contacts, ...).
// Severity: CRITICAL only for near-certain malicious combos; combos with plausible
// legitimate uses (R8 obfuscation, root tools, plugin frameworks, alt app stores)
// are MEDIUM/HIGH with the legitimate-use caveat written into the description.

import "dex"

rule Amar_Android_DynamicLoad_Network
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "HIGH"
        description = "Downloads DEX/JAR/APK code from a URL and loads it at runtime (DexClassLoader + loadClass + code URL). Classic dropper pattern. Plugin frameworks that fetch code modules can resemble this; review before acting."
        date = "2026-12-07"
    strings:
        $code_url = /https?:\/\/[^\s"']{4,}\.(dex|jar|apk)/
        $conn1 = "Ljava/net/HttpURLConnection;"
        $conn2 = "openConnection"
    condition:
        dex.is_dex and
        (dex.contains_string("Ldalvik/system/DexClassLoader;") or
         dex.contains_string("Ldalvik/system/PathClassLoader;") or
         dex.contains_string("Ldalvik/system/InMemoryDexClassLoader;")) and
        dex.contains_method("loadClass") and
        $code_url and
        ($conn1 or $conn2)
}

rule Amar_Android_Obfuscated_SensitiveApi
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "MEDIUM"
        description = "Heavily obfuscated code (many single-letter classes) combined with SMS/telephony identifier APIs. R8-obfuscated legitimate apps can look similar, so this is MEDIUM: suspicious only in combination, review the app's purpose."
        date = "2026-12-07"
    strings:
        $obf = /L[a-z]\/[a-z];/
        $api1 = "sendTextMessage"
        $api2 = "getDeviceId"
        $api3 = "getSubscriberId"
        $api4 = "getSimSerialNumber"
        $api5 = "getLine1Number"
    condition:
        dex.is_dex and
        #obf >= 10 and
        2 of ($api*)
}

rule Amar_Android_SMS_Interception
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "HIGH"
        description = "Intercepts incoming SMS: SMS_RECEIVED receiver that parses PDUs and calls abortBroadcast to suppress the message from other apps, with SMS permissions present. Legitimate SMS apps read messages but do not abort the broadcast."
        date = "2026-12-07"
    strings:
        $recv = "android.provider.Telephony.SMS_RECEIVED" ascii wide
        $perm1 = "android.permission.RECEIVE_SMS" ascii wide
        $perm2 = "android.permission.SEND_SMS" ascii wide
        $abort = "abortBroadcast"
        $pdu = "createFromPdu"
        $body = "getMessageBody"
    condition:
        dex.is_dex and
        $recv and
        $abort and
        ($pdu or $body) and
        ($perm1 or $perm2)
}

rule Amar_Android_Accessibility_Abuse
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "HIGH"
        description = "Accessibility service that reads window content / typed text AND draws overlays or performs global actions — the banking-trojan keylogging + overlay pattern. Legitimate accessibility tools retrieve window content but rarely combine it with overlays and text-change capture."
        date = "2026-12-07"
    strings:
        $svc = "Landroid/accessibilityservice/AccessibilityService;"
        $evt = "onAccessibilityEvent"
        $win1 = "getRootInActiveWindow"
        $win2 = "TYPE_VIEW_TEXT_CHANGED"
        $win3 = "canRetrieveWindowContent"
        $ovl1 = "TYPE_APPLICATION_OVERLAY"
        $ovl2 = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $act = "performGlobalAction"
    condition:
        dex.is_dex and
        $svc and
        $evt and
        ($win1 or $win2 or $win3) and
        ($ovl1 or $ovl2 or $act)
}

rule Amar_Android_Spyware_Exfiltration
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "CRITICAL"
        description = "Sends stolen personal data to a Telegram bot or Discord webhook: bot/webhook exfiltration endpoint combined with location access AND contacts/SMS/call-log access. Near-certain spyware; legitimate apps do not exfiltrate location plus contacts to a bot endpoint."
        date = "2026-12-07"
    strings:
        $exf1 = "api.telegram.org/bot"
        $exf2 = "discord.com/api/webhooks"
        $exf3 = "discordapp.com/api/webhooks"
        $loc1 = "getLastKnownLocation"
        $loc2 = "requestLocationUpdates"
        $loc3 = "android.permission.ACCESS_FINE_LOCATION" ascii wide
        $dat1 = "ContactsContract"
        $dat2 = "content://sms"
        $dat3 = "CallLog"
        $dat4 = "android.permission.READ_CONTACTS" ascii wide
    condition:
        dex.is_dex and
        ($exf1 or $exf2 or $exf3) and
        ($loc1 or $loc2 or $loc3) and
        ($dat1 or $dat2 or $dat3 or $dat4)
}

rule Amar_Android_Stalkerware_HideRecord
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "HIGH"
        description = "Hides its launcher icon (setComponentEnabledSetting disabling the LAUNCHER component) and records calls/audio (MediaRecorder with call audio source). Icon-hiding plus call recording is a stalkerware signature; legitimate call recorders do not hide their icon."
        date = "2026-12-07"
    strings:
        $hide1 = "setComponentEnabledSetting"
        $hide2 = "COMPONENT_ENABLED_STATE_DISABLED"
        $launch = "android.intent.category.LAUNCHER" ascii wide
        $rec1 = "Landroid/media/MediaRecorder;"
        $rec2 = "setAudioSource"
        $rec3 = "VOICE_CALL"
    condition:
        dex.is_dex and
        $hide1 and
        $hide2 and
        $launch and
        (($rec1 and $rec2) or $rec3)
}

rule Amar_Android_Dropper_Install
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "HIGH"
        description = "Downloads an APK and installs it through a PackageInstaller session with REQUEST_INSTALL_PACKAGES. Alternative app stores use the same APIs, so confirm the app is not a store you installed deliberately."
        date = "2026-12-07"
    strings:
        $perm = "android.permission.REQUEST_INSTALL_PACKAGES" ascii wide
        $inst = "Landroid/content/pm/PackageInstaller;"
        $sess1 = "createSession"
        $sess2 = "openSession"
        $mime = "application/vnd.android.package-archive"
        $act = "android.intent.action.INSTALL_PACKAGE" ascii wide
        $dl1 = "openConnection"
        $dl2 = /https?:\/\/[^\s"']{4,}\.apk/
    condition:
        dex.is_dex and
        $perm and
        $inst and
        ($sess1 or $sess2) and
        ($mime or $act) and
        ($dl1 or $dl2)
}

rule Amar_Android_CryptoMiner
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "HIGH"
        description = "Cryptocurrency mining: stratum pool protocol combined with mining method/algorithm strings. Dedicated mining apps exist but are rare and battery-draining; a miner hidden in an unrelated app is malicious."
        date = "2026-12-07"
    strings:
        $pool1 = "stratum+tcp://"
        $pool2 = "stratum+ssl://"
        $mine1 = "mining.subscribe"
        $mine2 = "mining.authorize"
        $mine3 = "cryptonight" nocase
        $mine4 = "randomx" nocase
        $mine5 = "xmrig" nocase
        $mine6 = "hashrate" nocase
    condition:
        dex.is_dex and
        ($pool1 or $pool2) and
        2 of ($mine*)
}

rule Amar_EICAR_Test
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "LOW"
        description = "EICAR antivirus test string detected. This is a harmless industry test file used to verify the scanner works; it is not malware."
        date = "2026-12-07"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Amar_Android_EncryptedPayloadLoader
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "HIGH"
        description = "Decrypts a bundled asset payload (.dat/.bin/.enc) with Cipher and loads it as code via DexClassLoader. Games encrypt assets but do not decrypt-and-load DEX code; this is a packed-malware loader pattern."
        date = "2026-12-07"
    strings:
        $assets = "Landroid/content/res/AssetManager;"
        $payload = /[A-Za-z0-9_-]{2,}\.(dat|bin|enc)/
        $cipher = "Ljavax/crypto/Cipher;"
        $dofinal = "doFinal"
        $loader1 = "Ldalvik/system/DexClassLoader;"
        $loader2 = "Ldalvik/system/InMemoryDexClassLoader;"
    condition:
        dex.is_dex and
        $assets and
        $payload and
        $cipher and
        $dofinal and
        ($loader1 or $loader2) and
        dex.contains_method("loadClass")
}

rule Amar_Android_Ransomware_Lock
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "CRITICAL"
        description = "Ransomware pattern: Device Admin lock/wipe/password-reset APIs combined with file encryption (Cipher) and ransom indicators (bitcoin/ransom/locked-file strings). Near-certain malicious; no legitimate consumer app combines all three."
        date = "2026-12-07"
    strings:
        $dpm = "Landroid/app/admin/DevicePolicyManager;"
        $lock = "lockNow"
        $wipe1 = "wipeData"
        $wipe2 = "resetPassword"
        $cipher = "Ljavax/crypto/Cipher;"
        $dofinal = "doFinal"
        $ransom1 = "bitcoin" nocase
        $ransom2 = "ransom" nocase
        $ransom3 = ".locked"
    condition:
        dex.is_dex and
        $dpm and
        $lock and
        ($wipe1 or $wipe2) and
        $cipher and
        $dofinal and
        ($ransom1 or $ransom2 or $ransom3)
}

rule Amar_Android_Overlay_Phishing
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "HIGH"
        description = "Overlay phishing: draws windows over other apps, watches which app is in the foreground (running tasks / usage stats), and loads a login/verify page in a WebView. Legitimate overlay apps (chat heads, filters) do not watch the foreground app and load credential pages."
        date = "2026-12-07"
    strings:
        $ovl1 = "TYPE_APPLICATION_OVERLAY"
        $ovl2 = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $wm = "Landroid/view/WindowManager;"
        $addview = "addView"
        $fg1 = "getRunningTasks"
        $fg2 = "queryUsageStats"
        $web1 = "loadUrl"
        $web2 = "loadDataWithBaseURL"
        $phish = /https?:\/\/[^\s"']*(login|verify|secure)[^\s"']*/
    condition:
        dex.is_dex and
        ($ovl1 or $ovl2) and
        $wm and
        $addview and
        ($fg1 or $fg2) and
        ($web1 or $web2) and
        $phish
}

rule Amar_Android_RootExploit_Exec
{
    meta:
        author = "Amar Security"
        source = "amar"
        severity = "MEDIUM"
        description = "Executes shell commands as root (su binary + Runtime.exec) with chmod/download behavior. Root managers and root tools legitimately do this, so MEDIUM: only alarming in an app that has no reason to need root."
        date = "2026-12-07"
    strings:
        $su1 = "/system/xbin/su"
        $su2 = "/system/bin/su"
        $rt = "Ljava/lang/Runtime;"
        $chmod = "chmod 777"
        $setexec = "setExecutable"
        $dl = "openConnection"
    condition:
        dex.is_dex and
        ($su1 or $su2) and
        $rt and
        dex.contains_method("exec") and
        ($chmod or $setexec or $dl)
}


// ---- Échap stalkerware rules (AssoEchap/stalkerware-indicators, CC BY 4.0) ----

rule snoopza : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'snoopza' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $s1 = "Server changed to " ascii
        $s2 = "snoopza.com" ascii
        $s3 = "Sim Update imsi:" ascii
        $s4 = "U5t8444cbWHTWgYtCtQE6PkPdteUIOVi" ascii
        $s5 = "jTfELCG992ee6YounW5MV7vsYtzseOp7" ascii
        $s6 = "getSimOperator" ascii
        $s7 = "install error: not exist " ascii
        $s8 = "MIPKOMONITOR" ascii
        $s9 = "3t2PYOBHw5QQ3MraExQvUA==" ascii


    condition:
        uint16(0) == 0x6564 and 7 of them
}

rule mspy : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'mspy' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $s1 = "mspy_keyboard_used" ascii
        $s2 = "multipart/form-data; boundary=+-=+-=-------+-=+-=" ascii
        $s3 = "mspyonline.com" ascii
        $s4 = "inputType=0x%08x%s%s%s%s%s" ascii
        $s6 = "/proc/%d/oom_score_adj" ascii
        $s7 = "/trackActiveViewUnit" ascii
        $s8 = "InstagramMessageItem" ascii
        $s9 = "KikMessageItem" ascii

    condition:
        uint16(0) == 0x6564 and 5 of them
}

rule spyhide {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'spyhide' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $s1 = "go_to_spyhide" ascii
        $s2 = "configure_hide" ascii
        $s3 = "cellphone-remote-tracker.com" ascii
        $s4 = "bi dont know!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!" ascii
        $s5 = "bmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm" ascii
        $s6 = "mojmadah@gmail.com" ascii
        $s7 = "www.virsis.net/client" ascii
        $s8 = "Gray_Dolphin" ascii
        $s9 = "new messageeeeeeeeeeeee= " ascii
        $s10 = "@number OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOout" ascii


    condition:
        uint16(0) == 0x6564 and 8 of them
}

rule onetopspy : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'onetopspy' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $s1 = "spy-call-active" ascii
        $s2 = "/BackupEmail/" ascii
        $s3 = "G_IS_WHATSAPP_INSTALLED" ascii
        $s4 = "G_LIST_RECORD_CALL_NUMBER" ascii
        $s5 = "1topspy.com" ascii
        $s6 = "duplicate key: " ascii
        $s7 = "setFacebookActive" ascii
        $s8 = "busybox rm -rf " ascii
        $s9 = "Unknown cmd: " ascii
        $s10 = "Testing A ton of commands" ascii
        $s11 = "PATH_BACKUP_FILE_SMS" ascii

    condition:
        uint16(0) == 0x6564 and 9 of them
}

rule ikeymonitor : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'ikeymonitor' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"
        author = "Jo Coscia"

    strings:
        $s1 = "emcpanel.com" nocase ascii
        $s2 = "Keylogger_Xposed" ascii
        $s3 = "iKeyMonitor" nocase ascii
        $s4 = "Reg_LKConnotbE" ascii
    condition:
        uint16(0) == 0x6564 and 4 of them
}

rule cerberus : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'cerberus' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"
        author = "Jo"

    strings:
        $s1 = "command NOT EXECUTED. Have you enabled it in Cerberus settings" ascii nocase
        $s2 = "support@cerberusapp.com" ascii nocase
        $s3 = "sendaudiofile.php" ascii
        $s4 = "comm/radar.php" ascii
        $s5 = "notifyowner.php" ascii
    condition:
        uint16(0) == 0x6564 and 4 of them
}

rule viptelefonprogrami : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'viptelefonprogrami' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $b64 = /[a-zA-Z0-9+\/]{70,}==/
        $re1 = /com\/[a-z]{8}\/[a-z]{8}\/protocol\/a;/
        $re2 = /com\/[a-z]{8}\/[a-z]{8}\/registration\/a;/
        $re3 = /com\/[a-z]{8}\/[a-z]{8}\/util\/a;/

    condition:
        uint16(0) == 0x6564 and #b64 > 1000 and all of ($re*)
}

rule viptelefonprogrami_jkl : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'viptelefonprogrami_jkl' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $s1 = "base64_decode" ascii
        $s2 = "MD5Transform" ascii
        $s3 = "Java_com_example_hellojni_HelloJni_get2" ascii
        $s4 = "tijni" ascii
        $s5 = "error - 2" ascii
        $s6 = "Success !!" ascii
        $s7 = "Fail !!" ascii

    condition:
        uint16(0) == 0x457f and 6 of them
}

rule android_police : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'android_police' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $s1 = "ANDROID_MONITOR_CHECKER" ascii
        $s2 = "AudioRecordThread" ascii
        $s3 = "CameraCapturer.java" ascii
        $s4 = "Not on camera thread." ascii
        $s5 = "Stop camera1 session on camera" ascii
        $s6 = "Wrong thread." ascii
        $s7 = "YuvConverter.convert" ascii
        $s8 = "bb392ec0-8d4d-11e0-a896-0002a5d5c51b" ascii
        $s9 = "disableNetworkMonitor" ascii
        $s10 = "info_prog_rec_screen_whatch_start" ascii

    condition:
        uint16(0) == 0x6564 and 8 of them
}

rule tracku : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'tracku' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $s1 = "/Hike/Media/hike Voice Messages" ascii
        $s2 = "/viber/media/Viber Images" ascii
        $s3 = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" ascii
        $s4 = "AudioTrackJavaThread" ascii
        $s5 = "Bxt2y1rUKoGVnD3pi73LivcES" ascii
        $s6 = "Camera device is in use already." ascii
        $s7 = "FITNESS_LOCATION_READ" ascii
        $s8 = "GetBucketLocation" ascii
        $s9 = "c/c/a/b/b$a" ascii
        $s10 = "org/webrtc/VideoFrameDrawer" ascii
        $s11 = "T56yAzZC2uHe7k" ascii

    condition:
        uint16(0) == 0x6564 and 9 of them
}

rule italianstalkerware : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'italianstalkerware' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"

    strings:
        $s1 = "DataMariaDbSalentoBellaSarda" nocase ascii
        $s2 = "IsScreenOnServiceMarinellaBella" ascii
        $s3 = "preInstallServiceAnacondameritocronicavolenzia" nocase ascii
        $s4 = "ScreenIsOnReceiverMarinellaBella" ascii

    condition:
        uint16(0) == 0x6564 and 4 of them
}

rule tispy : stalkerware {
    meta:
        source = "echap"
        severity = "CRITICAL"
        description = "Échap stalkerware YARA rule 'tispy' (DEX string signature)"
        source_file = "rules.yar"
        ref = "https://github.com/AssoEchap/stalkerware-indicators"
        sha256 = "0d8befa2d86f456dcaea8e14ed3d3d84fb3f523eb1168530660027be6bbc516f"

    strings:
        $func = { 6E 10 3? 01 06 00 0C 02 6E 10 3? 01 05 00 0C 00 71 10 ?? 00 00 00 0C 03 12 00 21 31 35 10 1A 00 48 01 03 00 21 24 94 04 00 04 48 04 02 04 B1 41 13 04 80 FF 35 41 08 00 D9 01 01 80 D9 01 01 7F }

    condition:
        uint16(0) == 0x6564 and $func
}
