# Final release execution queue — 62 unmapped requirements at Run #78
Baseline source 0ec362a78bb515a796dcdaf4c75109a541593fab; validated Run #78. Canonical names/priorities/test links remain in feature-map.tsv. This is an ordered snapshot, not a separate feature specification. All 121 related-source IDs also require completion review. Work across independent ready tasks rather than waiting for another stream's device tests. 

## A. Core system controls and restoration (3)
Current identity, complete role evidence, OEM/device fixture and exact undo. F180/F182 must not be enabled merely on user approval; verify supported OEM adapter and T26.

- F167 — Restore verified fields (T06,T22)
- F180 — Reviewed non-essential system and updated-system background control (T26)
- F182 — Approved non-essential system app inclusion (T26)

## B. App Manager (11)
Implement force-stop, reversible enable state, verified APK import, separate cache/data operations. Freeze requires persisted original state; temporary freeze requires expiry/recovery and device test. Uninstall/restore requires platform confirmation and separate system qualification.

- F087 — Force stop individual/bulk (T10,T11)
- F088 — Freeze/disable (T10,T11)
- F089 — Unfreeze/enable (T10,T11)
- F090 — Temporary freeze (T10,T11)
- F091 — Unused app hibernation (T10,T11)
- F092 — Bloatware review/current user uninstall (T10,T11)
- F093 — Restore preinstalled apps (T10,T11)
- F095 — Clear data (T10,T11)
- F096 — Cache-only when supported (T10,T11)
- F098 — APK install (T10,T11)
- F099 — App component control (T10,T11)

## C. Security and privacy (10)
Implement read-only evidence first, then verified permission/AppOps adapters. Protect fixed flags; no clipboard interception, unverified threat claims or hidden monitoring. Offline list provenance and expiry required.

- F076 — Picture-in-picture (T09)
- F082 — Auto start OEM (T09)
- F083 — Notification channels (T09)
- F126 — SDK/tracker fingerprints (T15,T16,T21,T22,T24)
- F134 — Camera/mic access audit (T15,T16,T21,T22,T24)
- F135 — Clipboard access when visible (T15,T16,T21,T22,T24)
- F141 — Known malware indicators (T15,T16,T21,T22,T24)
- F142 — Spyware risk indicators (T15,T16,T21,T22,T24)
- F145 — Temporary permissions (T15,T16,T21,T22,T24)
- F146 — Unused permission review (T15,T16,T21,T22,T24)

## D. Power and light automation (18)
Implement actual usage and system diagnostics, contextual profiles, cooldown, reversible scheduled action and reconciliation. Unknown battery data stays unavailable; no destructive automation.

- F030 — Adaptive usage learning (T07,T08,T18)
- F031 — Deep sleep restrictions (T07,T08,T18)
- F033 — Automatic wake-up suggestion (T07,T08,T18)
- F038 — Gaming/work/night profiles (T07,T08,T18)
- F042 — Process status (T17,T18,T23)
- F043 — Background duration (T17,T18,T23)
- F045 — Estimated app battery/mAh (T17,T18,T23)
- F046 — Wake locks (T17,T18,T23)
- F048 — Scheduled jobs (T17,T18,T23)
- F049 — Wake-up alarms (T17,T18,T23)
- F050 — Background data (T17,T18,T23)
- F051 — Battery drain ranking (T17,T18,T23)
- F058 — Battery life estimate (T17,T18,T23)
- F149 — Spam indicators (T04,T07,T22)
- F150 — Channel management if supported (T04,T07,T22)
- F152 — Time-based policy (T04,T07,T22)
- F153 — Delivery test (T04,T07,T22)
- F161 — Restore on end (T19)

## E. Network intelligence (20)
Read actual netpolicy, then implement supported UID rules and undo. General live connections require real forwarding engine and device tests across TCP/UDP IPv4/IPv6; endpoint/DNS rules and history follow; no payload retention or false attribution.

- F100 — Metered background restriction (T09,T14)
- F101 — Data Saver exemption (T09,T14)
- F102 — Network policy monitor (T09,T14)
- F104 — Live connections (T12–T15)
- F105 — Server IP/domain visible (T12–T15)
- F107 — Background/screen-off traffic (T12–T15)
- F108 — Connection frequency/history (T12–T15)
- F109 — First connection alert (T12–T15)
- F110 — Unknown endpoint review (T12–T15)
- F111 — Reputation/known malicious list (T12–T15)
- F112 — Tracker detection (T12–T15)
- F113 — Offline GeoIP optional (T12–T15)
- F114 — DNS history when visible (T12–T15)
- F115 — Upload anomaly (T12–T15)
- F117 — Domain/IP allow/block rules (T12–T15)
- F118 — Foreground-only internet approximate (T12–T15)
- F119 — Temporary access (T12–T15)
- F121 — Wi-Fi/mobile policy (T12–T15)
- F122 — Encrypted DNS optional (T12–T15)
- F123 — Always-on/lockdown opt-in (T12–T15)

## Cross-cutting completion gates
1. UI/UX: complete English/Bengali resources including advanced panels, approved artwork, accessible 48dp targets, compact and wide layouts, 200% text, reduced motion and real screenshots/TalkBack.
2. Each implementation updates canonical feature-map.tsv with source evidence, remaining limitations and test result, preserves original columns. Run integrity checker and Rust tests, Clippy, Kotlin compilation and Android lint.
3. Use a disposable test device/emulator for operations. Record T01–T26 real expected/actual evidence. Never treat code compilation as runtime support. Do not bypass protected roles or user consent. Reconcile interrupted transactions and preserve data.
4. No final APK until pre-build feature readiness and explicit owner approval; after approved release candidate, execute T25 and strict distribution gate. Any Android/OEM unsupported requirement needs explicit owner scope resolution, not silent omission.
