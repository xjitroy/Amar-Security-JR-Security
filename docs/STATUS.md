# Development evidence
All 183 feature requirements remain in scope. Initial implementation only; no feature is certified SUPPORTED until tested on the specified Android/device build. Original ZIP contains the authoritative feature matrix and UI reference; this initial commit does not yet include the complete original handoff files.
 
Implemented source (not compiled/tested yet):
- F001 inventory, subset F002/F003 search/user/system filter; F016 native settings routes; partial F017/F019/F020/F022/F025 package details.
- F014 Shizuku connection status/consent only, not privileged UserService.
- F006–F013, F180–F183: Rust pure planning/exclusion rules and tests, no actual privileged writes; reviewed-system UI flow not implemented.
- F027/F028 policy suggestions, not applied.
- Partial F055 battery temperature/voltage; F124/F128/F130 static indicators, not malware detection.
- Partial F170/F172/F176/F177/F178/F179 native UI/status, offline-only design and documentation.
 
Unimplemented: remaining scope including actual background/notification mutation, power profiles and automation, reviewed system app classification/evidence and bulk approvals, secure journal/readback/undo, VPN forwarding/firewall, runtime permission controls, APK tools, full battery and security diagnostics, complete localization and accessibility validation. Do not represent these as working. No fake values.
 
Build target pinned to API 35 and NDK 27.2 as an initial toolchain; API 36 compile/target migration and Android 16 compatibility must be verified. GitHub Actions configuration and Gradle wrapper are still needed. Host environment lacks Rust/Gradle/Android SDK. No final APK built. Before final APK obtain explicit user approval in Bengali.
