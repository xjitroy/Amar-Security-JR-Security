#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
# Pinned, signed-release-tag source identity, not a mutable branch.
revision=18edfae7e7fd8051c93bd4746ec69be91eb02dbb
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git init --quiet "$work/core"
git -C "$work/core" remote add origin https://github.com/OpenVPN/openvpn3.git
git -C "$work/core" fetch --quiet --depth=1 origin "$revision"
git -C "$work/core" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$work/core" rev-parse HEAD)" = "$revision"
cmake -S "$root/native/openvpn" -B "$work/build" -G Ninja \
    -DOPENVPN3_SOURCE="$work/core" -DCMAKE_BUILD_TYPE=Release -DUSE_MBEDTLS=OFF
cmake --build "$work/build" --parallel 2
ctest --test-dir "$work/build" --output-on-failure
echo "Host adapter qualification only; no Android APK or public relay connection."
