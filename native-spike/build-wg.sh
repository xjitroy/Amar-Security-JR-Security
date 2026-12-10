#!/bin/bash
# Build libamar_wg.so (wireguard-go + Amar cgo bridge) for arm64-v8a.
set -x
cd "$(dirname "$0")/wgbridge"
NDK="$HOME/Android/Sdk/ndk/27.2.12479018"
export PATH="$(dirname "$0")/../go/bin:$PATH"
export GOPATH="$HOME/workspace/goals/android-permission-manager-app/app-control-pro/native-spike/gopath"
export GOCACHE="$HOME/workspace/goals/android-permission-manager-app/app-control-pro/native-spike/gocache"
export GOOS=android
export GOARCH=arm64
export CGO_ENABLED=1
export CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang"
export CXX="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang++"

go mod tidy || exit 31
go build -buildmode=c-shared -ldflags="-s -w" -o libamar_wg.so . || exit 32
OUT_DIR="../../app/src/main/jniLibs/arm64-v8a"
mkdir -p "$OUT_DIR"
cp libamar_wg.so "$OUT_DIR/libamar_wg.so"
ls -la "$OUT_DIR/libamar_wg.so"
"$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm" -D "$OUT_DIR/libamar_wg.so" | grep -i " T wg" || true
echo WG_BUILD_OK
