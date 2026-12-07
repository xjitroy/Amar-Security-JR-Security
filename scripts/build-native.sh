#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$sdk" ]]; then echo 'ANDROID_HOME or ANDROID_SDK_ROOT required' >&2; exit 1; fi
export ANDROID_NDK_HOME="$sdk/ndk/27.2.12479018"
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
test -d "$ANDROID_NDK_HOME"
cd rust
cargo ndk -t arm64-v8a -t x86_64 -p 30 -o ../app/src/main/jniLibs build --release

cd yara-engine
cargo ndk -t arm64-v8a -t x86_64 -p 30 -o ../../app/src/main/jniLibs build --release --lib

cd ../local-monitor
cargo ndk -t arm64-v8a -t x86_64 -p 30 -o ../../app/src/main/jniLibs build --release --lib

cd ../wireguard-transport
cargo ndk -t arm64-v8a -t x86_64 -p 30 -o ../../app/src/main/jniLibs build --release --lib
