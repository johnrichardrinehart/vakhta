#!/usr/bin/env bash
# Filtered C compiler wrapper for Koka 3.2.2 -> static aarch64-linux-musl (UZ801 Cortex-A53 r0p0).
# Koka 3.2.2 emits host x86_64 flags (-march=haswell -mtune=native) even under --target-arch=arm64,
# and kklib's vendored mimalloc expands __DATE__/__TIME__ (rejected by zig cc's -Werror=date-time).
set -euo pipefail

ZIG_BIN="${ZIG_BIN:-zig}"
TARGET="${KOKA_ZIG_TARGET:-aarch64-linux-musl}"
CPU="${KOKA_ZIG_CPU:-cortex_a53+crc-crypto}"

args=()
is_link=1
for a in "$@"; do
  case "$a" in
  -c)
    is_link=0
    args+=("$a")
    ;;
  -march=* | -mtune=* | -g | -O0 | -O1 | -O2)
    ;;
  *)
    args+=("$a")
    ;;
  esac
done

if [ "$is_link" -eq 1 ]; then
  exec "$ZIG_BIN" cc -target "$TARGET" -mcpu="$CPU" -O3 -flto=full -static -Wl,-s "${args[@]}"
else
  exec "$ZIG_BIN" cc -target "$TARGET" -mcpu="$CPU" -O3 -flto=full -mfix-cortex-a53-835769 -Wno-date-time "${args[@]}"
fi
