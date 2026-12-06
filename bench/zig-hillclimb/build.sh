#!/usr/bin/env bash
# Reproducible static aarch64-linux-musl (UZ801 Cortex-A53 r0p0) build script
# for the Track A Zig 0.16 Performance Hill-Climb (C++23 ref -> A0 -> A1 -> A2 -> A3 -> A4).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-/tmp/zig-hillclimb-build}"
PROFDATA_A3="${2:-}"
PROFDATA_A4="${3:-}"

ZIG_BIN="${ZIG_BIN:-$(nix build --no-link --print-out-paths --builders '' nixpkgs#zig_0_16)/bin/zig}"
LLVM_DIR="${LLVM_DIR:-$(nix build --no-link --print-out-paths --builders '' nixpkgs#llvmPackages_21.llvm)/bin}"
BOLT_DIR="${BOLT_DIR:-$(nix build --no-link --print-out-paths --builders '' nixpkgs#llvmPackages_21.bolt)/bin}"
CRT_SRC="${CRT_SRC:-$(nix build --no-link --print-out-paths --builders '' nixpkgs#llvmPackages_21.compiler-rt.src)/compiler-rt/lib/profile}"
MIMALLOC_SRC="${MIMALLOC_SRC:-$(nix build --no-link --print-out-paths --builders '' nixpkgs#mimalloc.src)}"
READELF_BIN="${READELF_BIN:-$LLVM_DIR/llvm-readelf}"
OBJDUMP_BIN="${OBJDUMP_BIN:-$LLVM_DIR/llvm-objdump}"

mkdir -p "$OUT_DIR/bin" "$OUT_DIR/obj" "$OUT_DIR/prof"

export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-/tmp/zig-hillclimb-cache/global}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-/tmp/zig-hillclimb-cache/local}"
mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"

echo "=== Track A Hill-Climb Toolchains ==="
echo "zig      : $("$ZIG_BIN" version) ($ZIG_BIN)"
echo "llvm     : $LLVM_DIR"
echo "bolt     : $BOLT_DIR"
echo "target   : aarch64-linux-musl (-mcpu=cortex_a53+crc-crypto, static)"
echo "out_dir  : $OUT_DIR"

echo "=== [1/8] Generating deterministic fixtures (sse_10k.txt + lines_20k.txt) ==="
"$ZIG_BIN" cc -O2 "$SCRIPT_DIR/common/gen_fixtures.c" -o "$OUT_DIR/gen_fixtures_host"
"$OUT_DIR/gen_fixtures_host" "$OUT_DIR/sse_10k.txt" "$OUT_DIR/lines_20k.txt"
sha256sum "$OUT_DIR/sse_10k.txt" "$OUT_DIR/lines_20k.txt"

echo "=== [2/8] Building static aarch64 cold-start runner ==="
"$ZIG_BIN" cc \
  -target aarch64-linux-musl \
  -mcpu=cortex_a53+crc-crypto \
  -O2 -mfix-cortex-a53-835769 -static -Wl,-s \
  "$SCRIPT_DIR/common/runner.c" \
  -o "$OUT_DIR/bin/runner"

echo "=== [3/8] Building static aarch64 C++23 reference (cpp-ref) ==="
"$ZIG_BIN" c++ \
  -target aarch64-linux-musl \
  -mcpu=cortex_a53+crc-crypto \
  -std=c++23 \
  -O3 \
  -flto=full \
  -fno-exceptions \
  -fno-rtti \
  -Wno-nullability-completeness \
  -mfix-cortex-a53-835769 \
  -static \
  -Wl,-s \
  "$SCRIPT_DIR/cpp/main.cpp" \
  -o "$OUT_DIR/bin/cpp-ref"

echo "=== [4/8] Compiling static mimalloc 3.3.2 & compiler-rt profile runtime ==="
if [ ! -f "$OUT_DIR/obj/mimalloc.o" ]; then
  "$ZIG_BIN" cc \
    -target aarch64-linux-musl \
    -mcpu=cortex_a53+crc-crypto \
    -O3 -mfix-cortex-a53-835769 \
    -I"$MIMALLOC_SRC/include" -I"$MIMALLOC_SRC/src" \
    -DMI_STATIC_LIB=1 -Wno-date-time -Wno-everything \
    -c "$MIMALLOC_SRC/src/static.c" \
    -o "$OUT_DIR/obj/mimalloc.o"
fi

if [ ! -f "$OUT_DIR/obj/libclang_rt.profile.a" ]; then
  PROF_SRCS=(
    InstrProfiling.c
    InstrProfilingBuffer.c
    InstrProfilingFile.c
    InstrProfilingInternal.c
    InstrProfilingMerge.c
    InstrProfilingMergeFile.c
    InstrProfilingNameVar.c
    InstrProfilingPlatformLinux.c
    InstrProfilingUtil.c
    InstrProfilingValue.c
    InstrProfilingVersionVar.c
    InstrProfilingWriter.c
    GCDAProfiling.c
  )
  for s in "${PROF_SRCS[@]}"; do
    "$ZIG_BIN" cc \
      -target aarch64-linux-musl \
      -mcpu=cortex_a53+crc-crypto \
      -O2 -DCOMPILER_RT_HAS_UNAME=1 -DCOMPILER_RT_HAS_ATOMICS=1 -DCOMPILER_RT_HAS_FCNTL_LCK=1 \
      -I"$CRT_SRC" -I"$CRT_SRC/../../include" -Wno-everything \
      -c "$CRT_SRC/$s" \
      -o "$OUT_DIR/prof/${s%.c}.o"
  done
  "$ZIG_BIN" c++ \
    -target aarch64-linux-musl \
    -mcpu=cortex_a53+crc-crypto \
    -O2 -fno-exceptions -fno-rtti \
    -I"$CRT_SRC" -I"$CRT_SRC/../../include" -Wno-everything \
    -c "$CRT_SRC/InstrProfilingRuntime.cpp" \
    -o "$OUT_DIR/prof/InstrProfilingRuntime.o"
  "$ZIG_BIN" ar rcs "$OUT_DIR/obj/libclang_rt.profile.a" "$OUT_DIR/prof/"*.o
fi

build_zig() {
  local label="$1"
  shift
  (
    cd "$SCRIPT_DIR/zig"
    "$ZIG_BIN" build \
      --prefix "$OUT_DIR" \
      -Dtarget=aarch64-linux-musl \
      -Dcpu=cortex_a53+crc-crypto \
      -Doptimize=ReleaseFast \
      -Dlabel="$label" \
      "$@"
  )
}

echo "=== [5/8] Building Zig A0 (headless vs diagnostic TUI), A1 (NEON+CRC32), A2 (slab/smp/mimalloc) ==="
build_zig "zig-a0-headless" -Dstep=a0 -Dtui=false -Dslab=false
build_zig "zig-a0-tui" -Dstep=a0 -Dtui=true -Dslab=false
build_zig "zig-a1" -Dstep=a1 -Dtui=false -Dslab=false
build_zig "zig-a2-slab" -Dstep=a2 -Dtui=false -Dslab=true
build_zig "zig-a2-smp" -Dstep=a2 -Dtui=false -Dslab=true -Dsmp=true
build_zig "zig-a2-mimalloc" -Dstep=a2 -Dtui=false -Dslab=false -Dmimalloc=true -Dmimalloc-obj="$OUT_DIR/obj/mimalloc.o"
build_zig "zig-a2-slab-mi" -Dstep=a2 -Dtui=false -Dslab=true -Dmimalloc=true -Dmimalloc-obj="$OUT_DIR/obj/mimalloc.o"

echo "=== [6/8] Emitting Zig A3 & A4 LLVM bitcode and building Stage-1 PGO binaries ==="
build_zig "zig-a3" -Dstep=a3 -Dtui=false -Dslab=true -Demit-bc=obj/zig-a3.bc
"$ZIG_BIN" cc \
  -target aarch64-linux-musl \
  -mcpu=cortex_a53+crc-crypto \
  -O3 -mfix-cortex-a53-835769 \
  -fprofile-generate=/tmp/zig-hillclimb/pgo-raw-a3 \
  -static -Wl,-u,__llvm_profile_runtime \
  "$OUT_DIR/obj/zig-a3.bc" \
  "$OUT_DIR/obj/libclang_rt.profile.a" \
  -o "$OUT_DIR/bin/zig-a3-pgo-gen"

build_zig "zig-a4" -Dstep=a4 -Dtui=false -Dslab=true -Demit-bc=obj/zig-a4.bc
"$ZIG_BIN" cc \
  -target aarch64-linux-musl \
  -mcpu=cortex_a53+crc-crypto \
  -O3 -mfix-cortex-a53-835769 \
  -fprofile-generate=/tmp/zig-hillclimb/pgo-raw-a4 \
  -static -Wl,-u,__llvm_profile_runtime \
  "$OUT_DIR/obj/zig-a4.bc" \
  "$OUT_DIR/obj/libclang_rt.profile.a" \
  -o "$OUT_DIR/bin/zig-a4-pgo-gen"

if [ -n "$PROFDATA_A3" ] && [ -f "$PROFDATA_A3" ]; then
  echo "=== [7/8] Building Stage-2 PGO + Full LTO (zig-a3-pgo, zig-a4) & testing llvm-bolt ==="
  "$ZIG_BIN" cc \
    -target aarch64-linux-musl \
    -mcpu=cortex_a53+crc-crypto \
    -O3 -flto=full -mfix-cortex-a53-835769 \
    -fprofile-use="$PROFDATA_A3" \
    -Wno-profile-instr-unprofiled -Wno-profile-instr-out-of-date \
    -static -Wl,-s -Wl,--gc-sections \
    "$OUT_DIR/obj/zig-a3.bc" \
    -o "$OUT_DIR/bin/zig-a3-pgo"

  A4_PROF="${PROFDATA_A4:-$PROFDATA_A3}"
  "$ZIG_BIN" cc \
    -target aarch64-linux-musl \
    -mcpu=cortex_a53+crc-crypto \
    -O3 -flto=full -mfix-cortex-a53-835769 \
    -fprofile-use="$A4_PROF" \
    -Wno-profile-instr-unprofiled -Wno-profile-instr-out-of-date \
    -static -Wl,-s -Wl,--gc-sections \
    "$OUT_DIR/obj/zig-a4.bc" \
    -o "$OUT_DIR/bin/zig-a4"

  # Empirical llvm-bolt evaluation via zig build-exe --emit-relocs
  echo "--- Evaluating llvm-bolt on static aarch64 binary (--emit-relocs) ---"
  "$ZIG_BIN" cc \
    -target aarch64-linux-musl \
    -mcpu=cortex_a53+crc-crypto \
    -O3 -mfix-cortex-a53-835769 \
    -fprofile-use="$PROFDATA_A3" \
    -Wno-profile-instr-unprofiled -Wno-profile-instr-out-of-date \
    -c "$OUT_DIR/obj/zig-a3.bc" \
    -o "$OUT_DIR/obj/zig-a3-pgo.o"
  "$ZIG_BIN" build-exe \
    -target aarch64-linux-musl \
    -mcpu=cortex_a53+crc-crypto \
    -OReleaseFast -lc --emit-relocs \
    "$OUT_DIR/obj/zig-a3-pgo.o" \
    -femit-bin="$OUT_DIR/obj/zig-a3-emit-relocs"
  "$BOLT_DIR/llvm-bolt" "$OUT_DIR/obj/zig-a3-emit-relocs" \
    --instrument --instrumentation-file=/tmp/zig-hillclimb/bolt.fdata \
    -o "$OUT_DIR/obj/zig-a3-bolt-inst" \
    >"$OUT_DIR/bolt-run.log" 2>&1 || true
  cat "$OUT_DIR/bolt-run.log"
else
  echo "=== [7/8] Building pre-PGO zig-a4 (pass profdata as args 2 & 3 for Stage-2 PGO) ==="
  build_zig "zig-a4" -Dstep=a4 -Dtui=false -Dslab=true
fi

echo "=== [8/8] Static ELF, Size, & Disassembly Audit ==="
for p in "$OUT_DIR/bin/"*; do
  [ -f "$p" ] || continue
  b="$(basename "$p")"
  if "$READELF_BIN" -l "$p" | grep -q 'INTERP'; then
    echo "ERROR: $p has PT_INTERP (not static!)" >&2
    exit 1
  fi
  bytes=$(stat -c '%s' "$p")
  kib=$(awk "BEGIN { printf \"%.1f\", $bytes / 1024.0 }")
  disasm="$("$OBJDUMP_BIN" -d "$p" 2>/dev/null || true)"
  neon_cmeq=$(printf '%s\n' "$disasm" | grep -cE '\bcmeq\b' || true)
  neon_addlv=$(printf '%s\n' "$disasm" | grep -cE '\bu?addlv\b' || true)
  neon_shrn=$(printf '%s\n' "$disasm" | grep -cE '\bshrn\b' || true)
  crc_cnt=$(printf '%s\n' "$disasm" | grep -cE '\bcrc32[bhwx]\b' || true)
  crypto_cnt=$(printf '%s\n' "$disasm" | grep -cE '\b(aese|aesd|aesmc|aesimc|sha1|sha256|pmull)\b' || true)
  printf "%-18s %8d B (%6s KiB) | cmeq=%-3d addlv=%-2d shrn=%-2d crc32=%-2d crypto=%-2d\n" \
    "$b" "$bytes" "$kib" "$neon_cmeq" "$neon_addlv" "$neon_shrn" "$crc_cnt" "$crypto_cnt"
  if [ "$crypto_cnt" -ne 0 ]; then
    echo "ERROR: $b contains forbidden ARMv8 crypto instructions ($crypto_cnt)!" >&2
    exit 1
  fi
done
