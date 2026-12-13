# Amar Security / JR Security 2.1.10 (13)

This sideload prerelease continues the original `2.1.9` (12) import at `645b04e83fb643f3d943677b8ede6d13a0fdefb3`. Package `com.appcontrol.pro`; Android 11+ (API 30); target API 36. This update uses the signing certificate from the original 2.1.9 APK and is not a Google Play production release.

## Changes

- Scan notification and launcher reentry open the current scan without replacing its notification action, restarting the scan, or dropping legitimate progress. Cancellation remains scoped to its original scan run.
- Global VPN requires explicit activation and does not resume an old connection across Android reboot. Local Monitoring stays direct, and automatic security data updates stay enabled.
- VPN connection attempts use bounded parallel probes and prefer candidates with measured latency below 500 ms. **Connected** requires the actual tunnel, route acknowledgment, and a fresh verification of the exit address and country through the tunnel. Reachability probes are not guarantees of VPN latency.

## Build and verification

Use Java 21, Android SDK 36, build tools 36.0.0, and the checked-in Gradle 8.13 wrapper. Keep the existing package and signer for compatible sideload updates. The following tasks passed, including 116 targeted tests with no failures, errors or skips. The larger Gradle JVM settings resolved a build-only Metaspace exhaustion without changing app code or disabling lint.

```sh
./gradlew --max-workers=2 \
  '-Dorg.gradle.jvmargs=-Xmx2400m -XX:MaxMetaspaceSize=768m -Dfile.encoding=UTF-8 -Djava.net.preferIPv4Stack=true' \
  :app:assembleRelease :app:testDebugUnitTest \
  --tests '*vpnmode.*' --tests '*ScanCoordinator*' \
  --tests '*ScanNotificationContentTest' --tests '*ScanNotificationDeepLinkTest'
```

The downloaded APK is 105,666,763 bytes and its SHA-256 is `c2de93478d449a0cdb46dc705273ae8dff77d8d2e9b290d0616bab18bf2ef094`. The public certificate SHA-256 is `d05fb7426f25b322a84fba98b4f00291921a0450c59b9cb7e1e200455561a8c1`. The APK archive, signature, alignment and six tracked native binaries were checked. Signing credentials are not included.

The Android emulator stayed offline, so installation and the changed flows remain unverified on a handset. Check an in-place update from 2.1.9, then Smart Scan → Home → reopen from the scan notification and app launcher. Confirm that the active run persists, Global VPN stays off after reboot, and **Connected** is only shown once a real opted-in tunnel works.

For scope and detailed checks, see [scan reentry](SCAN-REENTRY-VERIFICATION.md) and [VPN startup](VPN-STARTUP-VERIFICATION.md).
