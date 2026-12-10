#!/bin/bash
# Build libamar_tunnel.so (Go: wireguard-go netstack + SOCKS5 + OpenVPN
# packet bridge) and libamar_tunnel_jni.so (C JNI shim) for arm64-v8a.
set -x
cd "$(dirname "$0")/tunnelbridge"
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
go build -buildmode=c-shared -ldflags="-s -w" -o libamar_tunnel.so . || exit 32
OUT_DIR="../../app/src/main/jniLibs/arm64-v8a"
mkdir -p "$OUT_DIR"
cp libamar_tunnel.so "$OUT_DIR/libamar_tunnel.so"
"$CC" -shared -fPIC -O2 -o "$OUT_DIR/libamar_tunnel_jni.so" ../amar_tunnel_jni.c -L"$OUT_DIR" -lamar_tunnel || exit 33
ls -la "$OUT_DIR/libamar_tunnel.so" "$OUT_DIR/libamar_tunnel_jni.so"
"$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm" -D "$OUT_DIR/libamar_tunnel.so" | grep -i " T tunnel" || true
"$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm" -D "$OUT_DIR/libamar_tunnel_jni.so" | grep -i " T Java_" || true
echo TUNNEL_BUILD_OK
