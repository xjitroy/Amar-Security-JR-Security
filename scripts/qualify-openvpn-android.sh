#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
abi="$1"
case "$abi" in
    arm64-v8a) openssl_target=android-arm64; clang_target=aarch64-linux-android; machine=AArch64 ;;
    x86_64) openssl_target=android-x86_64; clang_target=x86_64-linux-android; machine='Advanced Micro Devices X86-64' ;;
    *) echo "Unsupported Android ABI" >&2; exit 2 ;;
esac
# Qualification only; these reviewed source identities do not constitute a
# shipping security approval. No public relay connection or APK assembly.
: "$ANDROID_NDK_HOME"
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
test -x "$toolchain/llvm-readelf"
export PATH="$toolchain:$PATH"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fetch_pinned() {
    local dir="$1" url="$2" revision="$3"
    git init --quiet "$dir"
    git -C "$dir" remote add origin "$url"
    git -C "$dir" fetch --quiet --depth=1 origin "$revision"
    git -C "$dir" checkout --quiet --detach FETCH_HEAD
    test "$(git -C "$dir" rev-parse HEAD)" = "$revision"
}
fetch_pinned "$work/core" https://github.com/OpenVPN/openvpn3.git 18edfae7e7fd8051c93bd4746ec69be91eb02dbb
fetch_pinned "$work/asio" https://github.com/chriskohlhoff/asio.git 147f7225a96d45a2807a64e443177f621844e51c
fetch_pinned "$work/ssl" https://github.com/openssl/openssl.git 938b2b47eb2a7c2d12fd0f23aa14b560249883ca
fetch_pinned "$work/lz4" https://github.com/lz4/lz4.git aa4647fad575d01a874aaaadcdbe8e6a40e072f5
for patch in "$work"/core/deps/asio/patches/*.patch; do
    git -C "$work/asio" apply "$patch"
done
(
    cd "$work/ssl"
    ./Configure "$openssl_target" -D__ANDROID_API__=30 no-shared no-tests no-apps \
        --prefix="$work/ssl-install" --libdir=lib
    make -j2 build_libs
    make install_dev
)
"$toolchain/$clang_target"30-clang -fPIC -O2 -c "$work/lz4/lib/lz4.c" -o "$work/lz4.o"
"$toolchain/llvm-ar" rcs "$work/liblz4.a" "$work/lz4.o"
cmake -S "$root/native/openvpn" -B "$work/build" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-30 -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release -DOPENVPN3_SOURCE="$work/core" \
    -DASIO_INCLUDE_DIR="$work/asio/asio/include" \
    -DLZ4_INCLUDE_DIR="$work/lz4/lib" -DLZ4_LIBRARY="$work/liblz4.a" \
    -DOPENSSL_INCLUDE_DIR="$work/ssl-install/include" \
    -DOPENSSL_SSL_LIBRARY="$work/ssl-install/lib/libssl.a" \
    -DOPENSSL_CRYPTO_LIBRARY="$work/ssl-install/lib/libcrypto.a"
cmake --build "$work/build" --parallel 2
so="$work/build/libamar_openvpn_transport.so"
"$toolchain/llvm-readelf" -h "$so" | grep -F "$machine"
"$toolchain/llvm-readelf" -d "$so"
for symbol in evaluate run stop; do
    "$toolchain/llvm-nm" -D --defined-only "$so" > "$work/symbols.txt"
    grep -E "Java_in_amar_security_OpenVpnNativeBridge_$symbol$" "$work/symbols.txt"
done
# Explicitly reject Linux-host shared library sonames.
if "$toolchain/llvm-readelf" -d "$so" | grep -Eq 'lib(ssl|crypto|pthread|stdc\+\+|c)\.so\.[0-9]'; then
    echo "Unexpected host library dependency" >&2
    exit 1
fi
echo "Android $abi native library and JNI symbol qualification passed (not device testing or APK)."
