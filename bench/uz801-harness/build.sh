#!/usr/bin/env bash
# Reproducible static aarch64-linux-musl (UZ801 Cortex-A53 r0p0) build script
# for the Zig 0.16 vs C++23 vs Koka 3.2.2 benchmark harness.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-/tmp/uz801-bench-build}"

ZIG_BIN="${ZIG_BIN:-$(nix build --no-link --print-out-paths nixpkgs#zig_0_16)/bin/zig}"
KOKA_BIN="${KOKA_BIN:-$(nix build --no-link --print-out-paths nixpkgs#koka)/bin/koka}"
READELF_BIN="${READELF_BIN:-$(nix build --no-link --print-out-paths nixpkgs#binutils.out)/bin/readelf}"

mkdir -p "$OUT_DIR"

echo "=== Toolchains ==="
echo "zig     : $("$ZIG_BIN" version) ($ZIG_BIN)"
echo "koka    : $("$KOKA_BIN" --version | head -n 1) ($KOKA_BIN)"
echo "target  : aarch64-linux-musl (cortex_a53+crc-crypto, static)"
echo "out_dir : $OUT_DIR"

echo "=== [1/5] Generating deterministic 10,000-event SSE fixture ==="
"$ZIG_BIN" cc -O2 "$SCRIPT_DIR/common/gen_sse.c" -o "$OUT_DIR/gen_sse_host"
"$OUT_DIR/gen_sse_host" "$OUT_DIR/sse_10k.txt"
sha256sum "$OUT_DIR/sse_10k.txt"

echo "=== [2/5] Building static aarch64 W1 startup runner ==="
"$ZIG_BIN" cc \
  -target aarch64-linux-musl \
  -mcpu=cortex_a53+crc-crypto \
  -O2 -mfix-cortex-a53-835769 -static -Wl,-s \
  "$SCRIPT_DIR/common/runner.c" \
  -o "$OUT_DIR/runner"

echo "=== [3/5] Building static aarch64 Zig 0.16 benchmark ==="
"$ZIG_BIN" build-exe \
  -target aarch64-linux-musl \
  -mcpu=cortex_a53+crc-crypto \
  -OReleaseFast \
  -flto \
  -fstrip \
  -lc \
  "$SCRIPT_DIR/zig/src/main.zig" \
  -femit-bin="$OUT_DIR/bench-zig"

echo "=== [4/5] Building static aarch64 C++23 benchmark ==="
"$ZIG_BIN" c++ \
  -target aarch64-linux-musl \
  -mcpu=cortex_a53+crc-crypto \
  -std=c++23 \
  -O3 \
  -flto=full \
  -fno-exceptions \
  -fno-rtti \
  -mfix-cortex-a53-835769 \
  -static \
  -Wl,-s \
  "$SCRIPT_DIR/cpp/src/main.cpp" \
  -o "$OUT_DIR/bench-cpp"

echo "=== [5/5] Building static aarch64 Koka 3.2.2 benchmark ==="
rm -rf "$OUT_DIR/koka-build" "$OUT_DIR/bench-koka"
ZIG_BIN="$ZIG_BIN" timeout -k 5 300 "$KOKA_BIN" \
  -O2 \
  --target=c \
  --target-arch=arm64 \
  --cc="$SCRIPT_DIR/koka/aarch64-cc.sh" \
  --builddir="$OUT_DIR/koka-build" \
  -o "$OUT_DIR/bench-koka" \
  "$SCRIPT_DIR/koka/src/bench.kk"
chmod +x "$OUT_DIR/bench-koka"

echo "=== Static ELF & Size Verification ==="
for b in runner bench-zig bench-cpp bench-koka; do
  p="$OUT_DIR/$b"
  if "$READELF_BIN" -l "$p" | grep -q 'INTERP'; then
    echo "ERROR: $p has PT_INTERP (not static!)" >&2
    exit 1
  fi
  bytes=$(stat -c '%s' "$p")
  kib=$(awk "BEGIN { printf \"%.1f\", $bytes / 1024.0 }")
  printf "%-12s %8d bytes (%6s KiB) | %s\n" "$b" "$bytes" "$kib" "$(file -b "$p")"
done
