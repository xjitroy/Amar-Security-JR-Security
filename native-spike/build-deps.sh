#!/bin/bash
# OpenVPN3 Android arm64 deps spike build (-j1, time-boxed by caller)
set -x
cd "$(dirname "$0")"
export NDK="$HOME/Android/Sdk/ndk/27.2.12479018"
TOOLCHAIN="$NDK/build/cmake/android.toolchain.cmake"
COMMON="-DCMAKE_TOOLCHAIN_FILE=$TOOLCHAIN -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-30 -DCMAKE_BUILD_TYPE=Release"

# asio (header only)
[ -d asio ] || git clone --depth 1 --branch asio-1-30-2 https://github.com/chriskohlhoff/asio.git asio || exit 11

# mbedtls 3.6
[ -d mbedtls ] || git clone --depth 1 --branch v3.6.2 https://github.com/Mbed-TLS/mbedtls.git mbedtls || exit 12
if [ ! -f mbedtls-build/library/libmbedtls.a ]; then
  cmake -S mbedtls -B mbedtls-build $COMMON -DUSE_SHARED_MBEDTLS_LIBRARY=OFF -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=OFF || exit 13
  cmake --build mbedtls-build -j1 || exit 14
fi

# lz4
[ -d lz4 ] || git clone --depth 1 --branch v1.10.0 https://github.com/lz4/lz4.git lz4 || exit 15
if [ ! -f lz4-build/liblz4.a ]; then
  cmake -S lz4/build/cmake -B lz4-build $COMMON -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DLZ4_BUILD_CLI=OFF -DLZ4_BUILD_LEGACY_LZ4C=OFF || exit 16
  cmake --build lz4-build -j1 || exit 17
fi
echo DEPS_OK
ls -la mbedtls-build/library/ lz4-build/
