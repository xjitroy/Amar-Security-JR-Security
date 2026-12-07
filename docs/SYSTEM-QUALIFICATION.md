# System package qualification — T10/T11/T26
Status: UNTESTED. Compilation and parser fixtures do not qualify any device or target.

## Preconditions
- Owner explicitly approves a separate test build and use of a disposable test device/emulator. Do not test removal on the daily-use phone.
- Record manufacturer, Android version, build fingerprint, app source commit and exact target identity. Use a nonprivileged standalone preinstalled fixture on a supported system/product app partition; no platform-signed, privileged, shared UID, updated-system or protected-role target.
- Debug trial UI and shell adapter independently check the application debug flag; production writes remain disabled. A single identity-bound journal serializes the two trial types.
- Verify complete supported role/permission/dependency evidence and unchanged installed identity. Check AOSP default-allow evidence and compare native settings. Unknown or ambiguous evidence means stop.

## Background restriction
1. Confirm only the selected reviewed fixture; record default-allow and journal before the write.
2. Attempt package-level RUN_ANY_IN_BACKGROUND ignore. Capture actual reported state and actual effect on fixture's background work and notifications.
3. Verify other apps, launcher, calls, push, accessibility and VPN remain unaffected. Restore via Recovery Center. Read exact recognized default evidence; if AOSP reports a retained operation row or unavailable evidence, leave the journal unresolved, do not assert recovery.
4. Repeat interruption, Shizuku loss, changed identity, external state drift and negative protected-target cases. Reboot and check native state. OEM modes and updated-system targets remain unqualified.

## Current-user removal
1. Verify version and default enabled setting, exact AppOps default, no pending qualification record and Android user policy. Use a disposable fixture only. Record before-state identity.
2. Explicit typed package confirmation. Check only the primary user's installed flag changes and retained APK identity remains intact. Keep-data request is not a guarantee.
3. From Recovery Center, restore the same retained package via install-existing, compare installed flag, version, signer, UID and default enabled/AppOps evidence. Check fixture data independently; no claim of full data/config restore.
4. Test cancellation, policy denial, changed package/version, incomplete dependency evidence, failed restoration and another active journal. Preserve uncertain records.

## Release gate
Record expected/actual results and evidence for every case. No debug qualification result automatically enables production system writes. The updated-system path, OEM battery equivalence, bulk system changes, and dependency coverage must be separately implemented and tested. Always-on/lockdown remains opted out until general forwarding, recovery and reboot behavior pass acceptance.
