# Global VPN startup and connection verification

**Base:** Amar Security / JR Security 2.1.9 (version code 12), source import at `645b04e83fb643f3d943677b8ede6d13a0fdefb3`. See the separate [scan re-entry notes](SCAN-REENTRY-VERIFICATION.md).

## Source behavior

- Global VPN activation is written only when the service receives the explicit connection action. A remembered country remains visible without starting its tunnel after a reboot. Same-boot service recovery stays possible for an active session. A missing boot identity is restricted to the process which accepted the user's request. Upper-layer VPN consent remains required.
- An explicit stop or VPN permission revocation clears the active request. Asynchronous preparation cannot start a stopped or superseded request. A new native router must be re-verified rather than inheriting Connected.
- A warm country list is tried immediately. Candidate probes are bounded and concurrent. A positive measured/advertised latency below 500 ms takes priority over slower candidates; within the selected country, other eligible candidates stay available as fallback. A TCP/UDP reachability measurement is not a guarantee of the tunnel's eventual latency.
- Cold catalog discovery remains background and deduplicated, with a bounded wait per attempt. The same-country fallback advances through remaining candidates even when slow or unreachable servers came first.
- Connected requires transport establishment, a native tunnel routing acknowledgment, and fresh HTTPS public IP and country verification through the current SOCKS tunnel. Failed, unknown, or prematurely disconnected candidates never get a verified Connected event. No direct connection is counted as successful VPN verification.
- Security database/feed schedules, Local Monitoring's direct route, app package/version/signing settings and native binaries are unchanged. A real system VPN tunnel still requires the user's choice; automatic data-source updates are intentional network requests, not personal file upload.

## Verification and acceptance

- Six boot lifecycle tests passed in the isolated JVM harness with Android preference/settings collaborators simulated. Before the fix, the reboot, unstamped legacy preferences, and unavailable current boot identity tests failed as expected.
- All 62 focused Global VPN JVM logic tests passed (53 existing and 9 new), including 499 vs 500 ms precedence, non-starvation after a short batch, cancellation/transport loss during verification, and refusal to use a direct route for verification. Android classes were type-resolved against Android 36; no live third-party relay was probed.
- Full project Android 36 Kotlin/Java compilation and the focused Gradle JVM/Robolectric batch passed: **116 tests, 0 failures, 0 skipped** (84 VPN/security-policy tests and 32 scan tests). This included the real Android preference simulation in `DesiredEgressBootTest` and the notification identity regression. No installable APK or device instrumentation was run.
- Android device acceptance remains required. On a clean test profile: first launch and reboot after an active connection must leave Global VPN stopped; Local Monitoring keeps the direct public IP; VPN Connect must change the apparent IP to the selected country before claiming Connected; no available server remains unconnected and retryable; Stop during a pending probe/catalog load must not reconnect. Repeat on Wi-Fi and mobile data.
- Package identity, signing and public GitHub state were not changed in this source-only batch. No APK was built.
