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
