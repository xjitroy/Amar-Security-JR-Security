# Owner-approved scope decisions (2026-12-07)

- F082: direct OEM-specific Auto-start read/write is no longer required. Use normal Android background scheduling and user-started foreground services; native settings guidance remains optional. No OEM private API or forced autostart. Android can stop/defer work; force-stop is respected.
- F123: always-on/lockdown VPN is excluded by explicit earlier owner direction. User-started VPN continues while its service is permitted; no forced reboot startup.

Original 183 identifiers remain intact. Neither exclusion is implemented/verified or counted as such. Remaining active scope is 181 original requirements plus explicitly requested additions. T01–T26 remain mandatory, including Android lifecycle, VPN permission, recovery and install tests. The strict release gate now evaluates the 181 active original requirements plus all 26 original acceptance tests; the two exact owner-approved exclusions are explicitly checked as unimplemented, never certified. `--release --original-scope` preserves the original 183-feature audit. No other requirement or test is waived. No APK build authorized by this continuation.
