# Performance and responsiveness — release gate
Owner requires quick launch, polished natural animation, fast navigation, and native Android optimization even with the advanced feature set.

## Implemented in this batch
- Real Home composition starts immediately rather than waiting for the previous 650 ms branded screen; 220 ms transform/alpha entrance, no overlay or input blocking, system reduced-motion respected.
- App inventory and selected app inspection remain asynchronous. Usage history is loaded on relevant pages, not as a mandatory startup task. Shizuku status/setup reads run on IO dispatcher.
- Cache derived filter/sort by input, read reviewed identity approvals off the UI thread. Stable app-list item keys retained. No fake loading completion.
- UDP bounded worker counts, early exit from empty socket receives, no payload history. No always-on worker.

## Acceptance targets (not measured)
Test on owner's representative Vivo/Android phone plus lower-memory Android device or emulator; use optimized release candidate after explicit approval.
| Metric | Goal |
| --- | --- |
| Cold TTID | <= 1 second on representative device |
| Warm TTID | <= 500 ms |
| Entrance transition | 220 ms, never an artificial startup delay |
| Navigation | immediate visual response; noncritical content progressive |
| List scrolling | smooth at actual device refresh rate, investigate jank and long frames |
| Idle resources | no unnecessary periodic polling or sustained CPU work |
| Memory | measure PSS and allocation growth, no increasing trend during repeated navigation |
| Operations | show truthful per-target progress/result, don't block UI while awaiting device readback |

Record median/p95 cold and warm TTID and TTFD, frame timing, PSS, CPU and operation timing. Use Android Macrobenchmark/Perfetto and adb am start -W, dumpsys gfxinfo framestats, and dumpsys meminfo on disposable test hardware; compare before/after across repeated runs with a representative inventory. Profile release-mode rather than relying on debug builds. Optimize large app details sections, startup scan cost, and baseline profiles after profiling. Do not shorten or remove identity/permission checks, readbacks, undo/recovery, or accessibility. Do not assert speed improvements in measured milliseconds without actual results.

References: https://developer.android.com/topic/performance/issues/launch-time and https://developer.android.com/develop/ui/compose/performance/bestpractices .

## Detail-navigation optimization batch
- Divide the previously monolithic app detail item into eight selectable sections. Only the active section composes its tools; permission/component lists use lazy rows. All previous app detail panels remain reachable. English and Bengali section resources added. Opening from the Power, Notification, Monitor or Security page selects the relevant section.
- Separate app browsing and detail scroll states; preserve browse position when opening/closing a detail. Clear selected identity-dependent inspection state; inspect APK/storage/components only when their section is open. Battery exemption, battery broadcast read and optional notification access queries are moved off the main thread.
- Inventory refresh is separated from Shizuku-only status events, and initial scan starts after a frame-clock callback. Inventory still refreshes on activity resume. Review approvals refresh when returning from app details. No mutation checks removed.
- Finish confirmed work before changing section or navigating away. Existing durable journals reconcile interrupted mutations; actual navigation/cancellation and recovery behavior must be tested. UI grouping is an implementation choice; measure startup, detailed-screen first frame and scrolling on device before claiming speedup.
- Run #89 failed Android native compilation due to duplicate legacy UDP JNI reply export. Removed the obsolete IPv4 signature; host Rust tests and feature-map validation had passed. Fresh Android validation required.

## Inventory cancellation and recovery navigation
- Inventory scans now accept a cooperative cancellation checkpoint between packages, so a canceled UI refresh stops before the next package rather than completing obsolete work. A per-scan UID lookup cache reuses Android's actual package set for shared UIDs; all write-time identity/protection checks are unchanged.
- Usage evidence refresh depends on relevant screen visibility and activity resume, rather than each package or detail-section change. Ordinary app browsing does not request daily usage history. Power Saver row recommendations are memoized by the exact inputs.
- Recovery Center links open the appropriate Power, Notifications, Privacy or App Manager section directly. Preserve all existing journal/Undo checks. Verify section switching, missing identity and interrupted operations on device.
- These are code-level optimizations, not measured startup or RAM results.

## Network idle efficiency
- Adaptive tunnel poll: 1000 ms when no UDP socket exists, 50 ms while flows are open. TUN readiness wakes the worker immediately. Recheck session deadline and forwarding gate on wake; reuse the poll array. Disable the one-second UI sampling loop when discard inspection is not opted in. Network capability check cadence is reduced while idle. No measured CPU/battery savings claimed; profile real device, idle and active traffic separately.
