# Extra feature — Ad Block DNS (X001)
The original 183-ID registry is unchanged. X001 is extra, source implemented, device acceptance UNTESTED.

Home first card: Quick Apply AdGuard default, actual configured state and visible active-network status, Restore previous DNS, and All DNS options. Dedicated screen has eight preset cards, single-tap Apply, hostname and filtering scope, explicit copy + native settings fallback. English default, Bengali shell/actions. No automatic background DNS changes, VPN replacement, query history, telemetry or independent resolver service. Android Private DNS uses DNS-over-TLS; it sends DNS queries to the selected provider and can miss same-domain ads/video ads or apps with their own resolver. Presets are mutually exclusive.

## Providers (official documentation reviewed 2026-12-07)
- AdGuard Default: dns.adguard-dns.com — ads and trackers.
- AdGuard Family: family.adguard-dns.com — ads/trackers, adult content, supported Safe Search.
- AdGuard Unfiltered: unfiltered.adguard-dns.com — no blocking.
  https://adguard-dns.io/en/public-dns.html
- Control D Ads: p2.freedns.controld.com; Family: family.freedns.controld.com.
  https://docs.controld.com/docs/free-dns
- Cloudflare Security: security.cloudflare-dns.com; Family: family.cloudflare-dns.com. Not general ad blocking.
  https://developers.cloudflare.com/1.1.1.1/setup/android/
- Quad9 Security: dns.quad9.net. Not general ad blocking.
  https://docs.quad9.net/Setup_Guides/Android/Android_9%2B_%28Encrypted%29/

## Adapter and acceptance
- ADB Shizuku primary user, no active admin/restricted policy, no multiple visible profiles or visible VPN, exact readback of two fixed global Private DNS settings. Do not attempt to circumvent policy. Settings writes and active DNS validation are separate evidence; provider reachability depends on network. Restore preserves absent keys and pre-existing hostname, blocks external drift, retains interrupted journal, and permits switching among presets without losing the original. No hidden fallback to another provider.
- T-X001: Test fresh unset/default/automatic/off/custom mode, all presets (Wi-Fi/mobile, Android 12–16/Vivo), provider switching, missing permissions, managed restriction, visible VPN, captive portal, DNS-over-TLS failure, Shizuku loss between writes, process death, interrupted restore, external settings drift, restore original exact keys, and native fallback. Check actual Android setting and active-network Private DNS evidence; test a known provider-filtered domain with consent, do not claim total ad-blocking. Test English/Bengali, font scaling, TalkBack, dark/light/AMOLED. Local JVM tests only cover state/transition logic.
- Related next-step VPN hardening: refuse starting when any visible VPN is present before consent and establishment; validate duration before establishing tunnel. Does not prove other profiles/VPNs are absent. Full forwarding/always-on/lockdown still not implemented.
