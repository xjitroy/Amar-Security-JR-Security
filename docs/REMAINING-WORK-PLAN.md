# Seven remaining workstreams (owner continuation)
1. Validate exact current scan scheduling and all prior Android/Rust changes. Fix real compiler/test failures, retain strict acceptance.
2. Authorized free server provisioning: official public provider integration; no bypass or invented API; VPN Gate OpenVPN needs separately audited transport. Free country coverage and credentials unavailable remain blocked.
3. Guarded switching: preserve TUN, strict country/probe gating, same-shape pool, bounded retries, fail closed; device test and incompatible profile handover remain open.
4. Local TCP/UDP: recycle drained stack epochs at bounded admissions while keeping TUN; pending SYN lifecycle and UDP behavior, extension/fragment/ICMP coverage and actual device testing remain open.
5. Website protection: fresh validated exact public threat endpoint feed drop in both monitored data planes, independent switch (default on), no country block or TLS interception. Not full URL or encrypted DNS coverage.
6. Scoped download checks: file hash, next implement APK-pattern scan through isolated descriptor with resource limits, watch only explicitly authorized storage.
7. System-app network restriction: verify selected-app isolation and recovery; keep core/shared UID exclusions. Android one-VPN slot and privileged system bypass limits remain. No destructive automatic actions.
No final APK or release certification before validation.

Workstream 6: scoped downloaded APK snapshot now uses isolated YARA pattern review as well as local SHA-256. Targeted app scans retry incomplete coverage twice. Arbitrary documents and encrypted/private storage not comprehensively scanned. Source validation pending.

Workstreams 2/3/7: official VPNBook user-generation conditions and seven-day expiry remain an external dependency (https://www.vpnbook.com/freevpn/wireguard-vpn); VPN Gate official public CSV supports OpenVPN relay discovery, not WireGuard provisioning (https://www.vpngate.net/en/). Added cancellable bounded physical-network endpoint DNS and round-robin resolved address retry, matching effective DNS shape when configured filtering overrides provider DNS. Added explicit VPN conflict checks and dedicated discard DNS for selected-app isolation. No claim of unmonitored route leak prevention, automatic key enrollment, coverage of 27 countries or universal system isolation.

Coverage follow-up: full scan hash/pattern aggregate budgets increased to 4 GiB each, with 120s hash and 180s pattern time budgets, per-app limits retained. Exact inventory/hash/pattern counts saved in report, partial state when any check incomplete; old reports cannot imply full coverage. This does not claim comprehensive signatures or all files. Watched folder checks drain up to four three-file batches, verify unchanged file metadata before marking processed. Live ledger retains latest endpoints instead of dropping new records at capacity, exposes count of evictions. No APK; exact CI/device pending.
