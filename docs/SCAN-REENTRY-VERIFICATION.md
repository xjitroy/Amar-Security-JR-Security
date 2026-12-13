# Smart Scan re-entry verification (T16/T20)

Android baseline: Amar Security / JR Security 2.1.9 import (`645b04e83fb643f3d943677b8ede6d13a0fdefb3`).

## Source defects and changes

- The progress card and Local VPN notification issued activity tokens updated by their creator with the same request code, target, and no action. Android uses intent identity, not extras, to match these tokens, so the newest notification update could replace the other card's destination. Smart Scan now uses an isolated, immutable open token and routes the existing or newly created activity to the dashboard. Cancel is a separate, run-specific service token.
- The dashboard's first-report-missing path skipped its active-scan guard. Both launcher initialization triggers now attach in the synchronized process coordinator: no extra run ID, scan, or foreground-shell launch when a run already exists. Dashboard progress binds before report loading; a newly created activity entering an active scan skips the intro overlay.
- The foreground service mirrors existing progress instead of resetting to indeterminate on re-delivery. Failed Foreground Service promotion stops the shell, not the scan engine. Service teardown checks Android's latest start ID; sticky restoration requires an actual checkpoint. Progress-only posts are coalesced, while threat-count changes remain immediate.
- Cancellation before the engine coroutine's first dispatch no longer strands queued work. A rejected stale Cancel cannot clear the newer run's checkpoint. A coalesced scheduled request that is skipped after another scan finishes no longer leaves its worker waiting for a terminal state change that will not occur.

## Evidence and limitations

- Kotlin 2.2.21/JUnit host harness used the actual coordinator core, run-state declarations, scan notification content mapper and domain models, outside the Android composition root. `ScanCoordinatorCoreTest`, `ScanCoordinatorCancelTest` and `ScanNotificationContentTest`: **31/31 passed in each of five consecutive runs**.
- `ScanService.kt` type-checked against the official Android API 36 SDK jar with local AndroidX/UI/coordinator collaborator stubs. Checked actual manifest and source wiring for launcher/singleTop, distinct tokens and dashboard routing. Neither check executes Android lifecycle or notification UI.
- `ScanNotificationDeepLinkTest` is a Robolectric regression for token isolation. It passed in the targeted Android Gradle run alongside the other 31 scan tests; the combined VPN and scan batch was 116/116. Full Android debug source compilation also passed without producing an APK.
- Android target device, activity launch, screen-off/recents survival, and Vivo power management: **not tested** in this focused run. No app package was generated. The changes address reproducible source defects, not a confirmed on-device stack trace.

Device check when an approved artifact is available: start a scan, wait for non-zero progress, press Home, tap the scan card once while VPN Monitoring is enabled, verify the dashboard has the same running scan and no new Started sequence; repeat from the launcher (including after swiping the activity from Recents), and verify the VPN card continues to open its own destination. Confirm that only the explicit scan Cancel stops that run, and that a normal finish posts one summary.
