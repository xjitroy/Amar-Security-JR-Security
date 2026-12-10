#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="$HOME/.cargo/bin:$PATH"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  if [ -d "$HOME/Android/Sdk/ndk" ]; then
    LATEST_NDK="$(ls -1 "$HOME/Android/Sdk/ndk" | sort -V | tail -n 1)"
    if [ -n "$LATEST_NDK" ]; then
      export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/$LATEST_NDK"
    fi
  fi
fi

if [ -z "${ANDROID_NDK_HOME:-}" ] || [ ! -d "$ANDROID_NDK_HOME" ]; then
  echo "ERROR: ANDROID_NDK_HOME is not set and ~/Android/Sdk/ndk is not available yet." >&2
  exit 1
fi

PROFILE_FLAG=""
if [ "${1:-debug}" = "release" ]; then
  PROFILE_FLAG="--release"
fi

cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o "$ROOT_DIR/app/src/main/jniLibs" \
  build -p acp-jni $PROFILE_FLAG
