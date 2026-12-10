#!/bin/bash
# Build libamar_ovpn.so (OpenVPN3 core + Amar JNI bridge) for arm64-v8a.
set -x
cd "$(dirname "$0")"
NDK="$HOME/Android/Sdk/ndk/27.2.12479018"
CXX="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang++"
OUT_DIR="../app/src/main/jniLibs/arm64-v8a"
mkdir -p "$OUT_DIR" ovpn-build

"$CXX" -std=c++20 -O1 -fPIC -shared \
  -DASIO_STANDALONE -DUSE_ASIO -DHAVE_LZ4 -DUSE_MBEDTLS -DFMT_HEADER_ONLY \
  -Iopenvpn3 \
  -Iopenvpn3/client \
  -Iasio/asio/include \
  -Imbedtls/include \
  -Ilz4/lib \
  -Ifmt/include \
  -Wno-deprecated-declarations \
  openvpn3/client/ovpncli.cpp \
  openvpn3/openvpn/crypto/data_epoch.cpp \
  amar_ovpn_bridge.cpp \
  -o ovpn-build/libamar_ovpn.so \
  mbedtls-build/library/libmbedtls.a \
  mbedtls-build/library/libmbedx509.a \
  mbedtls-build/library/libmbedcrypto.a \
  lz4-build/liblz4.a \
  -static-libstdc++ -llog || exit 21

"$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" ovpn-build/libamar_ovpn.so
cp ovpn-build/libamar_ovpn.so "$OUT_DIR/libamar_ovpn.so"
ls -la "$OUT_DIR/libamar_ovpn.so"
"$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm" -D "$OUT_DIR/libamar_ovpn.so" | grep -i "Java_com_appcontrol" || true
echo OVPN_BUILD_OK
