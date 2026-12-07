# Remaining 47 — executable task queue

Baseline Run #79 passed. This queue records implementation intent, not completed code. Original feature-map.tsv remains authoritative. Reuse existing modules; run independent tasks concurrently where tooling permits. Do not enable unqualified system writes or advertise general VPN forwarding before real acceptance.

| Feature | Workstream | Implementation task | Acceptance |
|---|---|---|---|
| F030 Adaptive usage learning | S4-PowerAutomation | Read 7/30-day usage buckets with identity and coverage checks; Rust recency/frequency rule; review suggestions. | T07,T08,T18 |
| F031 Deep sleep restrictions | S4-PowerAutomation | Use supported reversible background/idle adapters only, explicit opt-in, preserve push and essential roles. | T07,T08,T18 |
| F033 Automatic wake-up suggestion | S4-PowerAutomation | Suggest re-enabling recorded restricted apps when observed usage changes; never infer alarms from absent data. | T07,T08,T18 |
| F038 Gaming/work/night profiles | S4-PowerAutomation | Add Gaming/Work/Night user-selected profiles, explicit preview, preserve existing protection rules. | T07,T08,T18 |
| F043 Background duration | S4-PowerAutomation | Read supported foreground-service and visible durations separately; use privileged validated process evidence for actual background duration. | T17,T18,T23 |
| F045 Estimated app battery/mAh | S4-PowerAutomation | Parse supported OS battery stats with schema and UID checks; estimates labeled, missing unavailable. | T17,T18,T23 |
| F046 Wake locks | S4-PowerAutomation | Read bounded battery/power wake-lock summaries with attribution; no global reset. | T17,T18,T23 |
| F048 Scheduled jobs | S4-PowerAutomation | Read per-package supported job evidence, redact extras, verify identity. | T17,T18,T23 |
| F049 Wake-up alarms | S4-PowerAutomation | Read per-package supported alarm/wakeup metadata; never expose intent payloads. | T17,T18,T23 |
| F051 Battery drain ranking | S4-PowerAutomation | Rank only comparable OS-reported estimated UID power within same observation window. | T17,T18,T23 |
| F058 Battery life estimate | S4-PowerAutomation | Estimate remaining battery from compatible observed discharge intervals, with conservative validity and uncertainty. | T17,T18,T23 |
| F082 Auto start OEM | S3-SecurityPrivacy | OEM capability registry; exact verified adapter for Vivo auto-start, native fallback otherwise. | T09 |
| F090 Temporary freeze | S2-AppManager | Persist original enabled state and deadline; recover with explicit expiry semantics and fail-safe on Shizuku loss. | T10,T11 |
| F091 Unused app hibernation | S2-AppManager | Usage review plus native unused-app settings or verified hibernation adapter; protect current role apps. | T10,T11 |
| F092 Bloatware review/current user uninstall | S2-AppManager | Preinstalled dependency review and individually confirmed current-user removal only after device qualification. | T10,T11 |
| F093 Restore preinstalled apps | S2-AppManager | Restore previously removed preinstalled package with verified identity and explicit original-state record. | T10,T11 |
| F095 Clear data | S2-AppManager | Separate Android-confirmed clear-data path; no data recovery claim; exclude protected targets. | T10,T11 |
| F096 Cache-only when supported | S2-AppManager | Cache-only capability adapter; verify before/after, never substitute clear-data. | T10,T11 |
| F099 App component control | S2-AppManager | Component identity, type and enabled-state review; narrowly scoped reversible state changes only for verified safe targets. | T10,T11 |
| F104 Live connections | S5-Network | Integrate reviewed Rust TUN forwarding implementation with protected outbound sockets and live flow state; device test first. | T12–T15 |
| F105 Server IP/domain visible | S5-Network | Extract destination IP from validated packet metadata, domain only from genuine observable DNS association. | T12–T15 |
| F108 Connection frequency/history | S5-Network | Bounded local connection metadata history, retention and user deletion. | T12–T15 |
| F109 First connection alert | S5-Network | First-seen endpoint notification on opt-in; deduplicate and cooldown. | T12–T15 |
| F110 Unknown endpoint review | S5-Network | User endpoint review list; distinguish observed from unknown reputation. | T12–T15 |
| F111 Reputation/known malicious list | S5-Network | Import licensed, hash-verified, expiring offline indicators; never claim unknown means safe. | T12–T15 |
| F112 Tracker detection | S5-Network | Exact domain fingerprint matching from trusted versioned list; no payload interception. | T12–T15 |
| F113 Offline GeoIP optional | S5-Network | Optional offline licensed GeoIP database, version/provenance and accuracy limits. | T12–T15 |
| F114 DNS history when visible | S5-Network | Parse only visible DNS metadata, reject malformed packets, encrypted DNS unknown. | T12–T15 |
| F115 Upload anomaly | S5-Network | Compare actual upload counters over compatible windows; contextual thresholds and uncertainty. | T12–T15 |
| F117 Domain/IP allow/block rules | S5-Network | Typed per-app IP/domain allow/block rules on forwarding engine with conflict precedence and undo. | T12–T15 |
| F118 Foreground-only internet approximate | S5-Network | Approximate foreground-only gating with fresh usage evidence and fail-safe behavior. | T12–T15 |
| F119 Temporary access | S5-Network | Time-limited explicit access rule with monotonic deadline and recovery semantics. | T12–T15 |
| F121 Wi-Fi/mobile policy | S5-Network | Transport-aware rule enforcement on actual active network; handle handoff and unknown states. | T12–T15 |
| F122 Encrypted DNS optional | S5-Network | Read OS private DNS evidence; optional actual encrypted resolver only after forwarding and leak tests. | T12–T15 |
| F123 Always-on/lockdown opt-in | S5-Network | Always-on/lockdown support only after validated forwarding, startup/reboot/recovery and explicit consent. | T12–T15 |
| F126 SDK/tracker fingerprints | S3-SecurityPrivacy | Bounded manifest/DEX metadata fingerprint scan against versioned licensed SDK identifiers; distinguish presence from behavior. | T15,T16,T21,T22,T24 |
| F135 Clipboard access when visible | S3-SecurityPrivacy | Report only OS-visible clipboard access evidence; no clipboard content collection or background interception. | T15,T16,T21,T22,T24 |
| F141 Known malware indicators | S3-SecurityPrivacy | Exact verified hash/signing indicator matches against trusted offline list; no invented malware labels. | T15,T16,T21,T22,T24 |
| F142 Spyware risk indicators | S3-SecurityPrivacy | Transparent permission/role combination indicators, not spyware diagnosis; show source evidence and limitations. | T15,T16,T21,T22,T24 |
| F145 Temporary permissions | S3-SecurityPrivacy | Temporary runtime permission grants with fixed-flag checks, persisted original grant/flags, expiration reconciliation. | T15,T16,T21,T22,T24 |
| F146 Unused permission review | S3-SecurityPrivacy | Review observed app usage and granted dangerous permissions; don't infer individual permission use; native unused-app settings. | T15,T16,T21,T22,T24 |
| F152 Time-based policy | S4-PowerAutomation | Explicit time-based notification rules with exact permission-state undo and conflict checks. | T04,T07,T22 |
| F153 Delivery test | S4-PowerAutomation | Opt-in own test notification with actual callback/receipt evidence; external message delivery tested by user on fixture. | T04,T07,T22 |
| F161 Restore on end | S4-PowerAutomation | Restore recorded changed state on rule end only with matching identity/current state; retain unresolved journal. | T19 |
| F167 Restore verified fields | S1-Core | Snapshot diff preview and supported per-field adapters with original identity/current state verification, no blanket restore. | T06,T22 |
| F180 Reviewed non-essential system and updated-system background control | S1-Core | Qualify reviewed nonessential system/updated-system targets and verified OEM/AOSP background adapter; T26 on device before writes. | T26 |
| F182 Approved non-essential system app inclusion | S1-Core | Include explicitly approved, independently qualified system targets in power profile previews; never bypass F180. | T26 |
