# Amar Security 2.1.9

This import branch contains the editable Android/Rust project from the owner-provided v2.1.9 source kit, with the original app package and version unchanged. The repository's prior main branch is preserved.

- App ID: `com.appcontrol.pro`; version `2.1.9`, code `12`.
- Supplied APK: Android 11+ (min API 30), target API 36, arm64-v8a / armeabi-v7a / x86_64.
- The APK is the original file from the owner; its Android v3 signature verifies. It is **Android Debug-key signed**, not a production-signed or Play Store build.
- The GitHub Release for this import includes the exact owner-provided editable source ZIP, including Cargo's offline `vendor/` dependencies. Use the extracted full source ZIP for an offline build, or copy its `vendor/` folder to the checkout root. The prebuilt native libraries in `app/src/main/jniLibs/` are from the source kit.
- Signing keys/passwords and the encrypted outer delivery kit are excluded. No APK or AAB was rebuilt for this import. No device test or Play publication was performed.

See `LICENSES.md` for third-party dependency notices.
