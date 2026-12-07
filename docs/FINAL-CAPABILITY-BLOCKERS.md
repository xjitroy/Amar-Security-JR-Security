# Remaining direct capability gates

F082 and F123 are still UNMAPPED for direct implementation. The new read-only diagnostics and native-settings handoffs are not equivalent to working direct control.

## F082 — OEM Autostart (T09)
- Existing app details show actual model/API and open a resolved exported system settings handler after checking the selected installed package identity. vivo/iQOO navigation is advisory only. No OEM state is inferred from AOSP AppOps or battery exemptions.
- Reference: https://www.vivo.com/za/en/support/questionList?categoryId=2318 and the vivo device user guide (Settings > Apps > Special app access).
- To qualify direct control, record exact firmware/model and a documented or vendor-supported interface with actual authorized state read/write and reset semantics. Test a disposable ordinary app and confirm actual native Autostart before/after, fixed-policy refusal, identity change, interrupted operation, reboot and exact Undo. Do not guess undocumented provider columns, hidden transaction IDs or shell commands. If no supported interface exists on the target firmware, retain native fallback and explicitly resolve the product scope with the owner.

## F123 — Always-on/lockdown (T12–T15)
- Production service still declares SUPPORTS_ALWAYS_ON=false and rejects its own always-on/lockdown session. New policy evidence displays visible VPN and reported secure settings; detects known conflicts before consent and establishment. Missing secure values and limited package/network visibility cannot prove absence of another VPN. No system VPN settings are written.
- Reference: https://developer.android.com/develop/connectivity/vpn and https://developer.android.com/reference/android/net/VpnService .
- Existing engine is single-app discard or a time-limited single IPv4 UDP host test, not a general internet-preserving VPN. Complete reviewed dual-stack TCP/UDP forwarding and protected socket lifecycle first. Validate DNS, fragmentation, MTU, network switching, flow expiry, resource consumption, consent/revoke and excluded/essential apps; no payload logs. Test on disposable emulator/real device with known fixtures. Preserve normal connectivity for all unblocked traffic.
- Only after T12–T15 acceptance, implement explicit persistent policy, safe OS-started service recovery, reboot and process-death behavior and native opt-in. Test fail-closed lockdown, disconnect, recovery and manual disable through Android settings. Do not enable lockdown on a daily-use phone during qualification.

## Release
181 of 183 IDs have related source, not necessarily full functionality. F082/F123 remain open; all device acceptance statuses are untested. System-app qualification is debug only. New diagnostics do not satisfy final release gates. No APK built.

## F082 follow-on: automatically resolved native review
Vivo/iQOO, Xiaomi/Redmi/POCO and Oppo/Realme/OnePlus community-reported startup activity candidates are selected by exact brand/manufacturer; verify each enabled exported system activity and its required permission before explicit launch. Identity is checked off the UI thread. On launch failure fall back to trusted system Settings. Separate Enable/Disable review instructions are localized EN/BN, not direct switches or verified state. No undocumented vendor command, provider write, accessibility click automation or background mutation. Sources: vivo support FAQ (https://www.vivo.com/za/en/support/questionList?categoryId=2318), community component references (https://github.com/judemanutd/AutoStarter and https://github.com/XomaDev/MIUI-Autostart/issues/22), Android protected SettingsPreferenceService (https://developer.android.com/reference/android/service/settings/preferences/SettingsPreferenceService). Direct F082 remains UNMAPPED pending a documented supported read/write interface and device proof; no universal API was established. Candidate settings route itself is device-untested.

### Owner-requested batch review and warning
Home Autostart opens the existing lazy multi-select inventory, supports select-all filtered, and sends selected targets to one On/Off review. Known messaging packages, protected roles and system apps get red advisory warning; disable of important apps requires a second warning with continue option. Warnings do not prohibit native settings navigation. Recheck every selected package identity off the UI thread. Open native settings once for manual switching; no direct bulk write, no assumed verification, no change to privileged safety guards. F082 remains open for direct functionality.

### Multi-selection usability and identity freshness
CI #107/#108 passed all source jobs. Selection now retains a package UID/signature/update identity across searches and filters; only matching identity survives inventory refresh, unknown identity is never silently selected. Select-all affects matching apps only; count includes hidden selections, and clear-all is explicit. Red warning in app list, expandable bulk preview and important-only review. No OEM write path added. New CI and device validation pending.

## Adjacent app-management batch
CI #109 passed. F082 direct read/write remains unavailable; Android SettingsPreferenceService is permission-protected and requires OEM exposure of a preference, not a universal autostart API. Continue independent F087 work: bounded 20-app bulk Force Stop via existing verified identity/role checks, preflight, recovery exclusion, explicit confirmation, typed outcomes and stop on uncertain/rejected result. Cancellation stops future targets, not an already-issued Binder operation. EN/BN UI, no system app bypass or data deletion. New CI/device validation required.
