# Amar Security / App Control Pro
Rust-first Android utility, based on App Control Pro handoff v1.1 (183 requirements, 26 device test cases). Primary target Vivo T4 5G / Android 16; min API 30. Native Kotlin/Compose is only framework and UI glue.
 
**Status: initial implementation, not a complete application.** No APK, Android build, Shizuku writes or device tests verified. See docs/STATUS.md. Final APK requires explicit owner approval in Bengali. Do not publish private logs, signing keys or credentials: this repository is public.

Linux prerequisites: JDK 17, Android SDK 35, NDK 27.2.12479018, Gradle 8.9, Rust stable, cargo-ndk 3.5.4. Install target arm64-v8a (aarch64-linux-android); add x86_64 for emulator. Run cargo test --manifest-path rust/Cargo.toml for native tests; gradle :app:compileDebugKotlin and :app:lintDebug for Android checks. No APK build until approved. Toolchain is a conservative initial pin, not a latest-version assertion.
