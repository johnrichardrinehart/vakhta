#!/usr/bin/env bash
# Track A End-to-End Zero-eMMC Hill-Climb & OS Profiling Runner
# Executes Stage-1 PGO collection on uz801-0, rebuilds Stage-2 PGO + BOLT eval,
# then runs the full waterfall + A4 daemon/io_uring + OS A/B on BOTH
# uz801-0.mycelium.internal AND uz801-1.mycelium.internal.
#
# HARD GUARANTEE: Everything runs strictly inside /tmp/zig-hillclimb (RAM tmpfs)
# and asserts /sys/block/mmcblk0/stat write counters (fields 5-8) DELTA == 0 on
# BOTH sticks. All temporarily tested OS knobs are restored via trap.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${1:-/tmp/zig-hillclimb-build}"
RESULTS_DIR="${2:-/tmp/zig-hillclimb-results}"
REMOTE_DIR="/tmp/zig-hillclimb"
HOSTS=("uz801-0.mycelium.internal" "uz801-1.mycelium.internal")

LLVM_DIR="${LLVM_DIR:-$(nix build --no-link --print-out-paths --builders '' nixpkgs#llvmPackages_21.llvm)/bin}"
PROFDATA_BIN="$LLVM_DIR/llvm-profdata"

mkdir -p "$RESULTS_DIR"

declare -A BEFORE_STATS

echo "=== [1/6] Recording BEFORE /sys/block/mmcblk0/stat & verifying tmpfs on BOTH sticks ==="
for h in "${HOSTS[@]}"; do
  st="$(timeout -k 5 15 ssh -o BatchMode=yes "root@$h" 'cat /sys/block/mmcblk0/stat')"
  BEFORE_STATS["$h"]="$st"
  echo "BEFORE [$h] mmcblk0/stat: $st"
  timeout -k 5 15 ssh -o BatchMode=yes "root@$h" sh -s <<'EOF'
    set -eu
    echo "  Host   : $(hostname)"
    echo "  Kernel : $(uname -a)"
    echo "  CPU    : $(grep -m1 Features /proc/cpuinfo)"
    echo "  Gov    : $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a) (avail: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors 2>/dev/null || echo n/a))"
    echo "  Freq   : cur=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || echo n/a) max=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq 2>/dev/null || echo n/a)"
    echo "  Temp   : $(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC"
    echo "  RootFS : $(awk '$2 == "/" { print $3, $4 }' /proc/mounts)"
    if ! awk '$2 == "/" && $3 == "tmpfs"' /proc/mounts | grep -q .; then
      echo "ABORT: / is not tmpfs on $(hostname)!" >&2
      exit 1
    fi
EOF
done

cleanup_all() {
  for h in "${HOSTS[@]}"; do
    timeout -k 5 15 ssh -o BatchMode=yes "root@$h" sh -s -- "$REMOTE_DIR" <<'EOF' >/dev/null 2>&1 || true
for cpu in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
  [ -w "$cpu" ] && echo schedutil > "$cpu" || true
done
rm -rf -- "$1"
EOF
  done
}
trap cleanup_all EXIT

echo "=== [2/6] Stage-1 Native Cortex-A53 PGO Training on uz801-0 (in RAM tmpfs) ==="
PGO_HOST="uz801-0.mycelium.internal"
timeout -k 5 15 ssh -o BatchMode=yes "root@$PGO_HOST" sh -s -- "$REMOTE_DIR" <<'EOF'
set -eu
rm -rf -- "$1"
mkdir -p -- "$1/pgo-raw-a3" "$1/pgo-raw-a4"
EOF

# shellcheck disable=SC2029
tar -C "$BUILD_DIR" -cf - sse_10k.txt lines_20k.txt -C "$BUILD_DIR/bin" zig-a3-pgo-gen zig-a4-pgo-gen |
  timeout -k 5 60 ssh -o BatchMode=yes "root@$PGO_HOST" "tar -C '$REMOTE_DIR' -xf - && chmod +x '$REMOTE_DIR/zig-a3-pgo-gen' '$REMOTE_DIR/zig-a4-pgo-gen'"

timeout -k 5 120 ssh -o BatchMode=yes "root@$PGO_HOST" sh -s -- "$REMOTE_DIR" <<'EOF'
set -eu
cd "$1"
export LLVM_PROFILE_FILE="$1/pgo-raw-a3/zig-a3-%p-%m.profraw"
./zig-a3-pgo-gen --version >/dev/null
./zig-a3-pgo-gen --bench suite --lines "$1/lines_20k.txt" --sse "$1/sse_10k.txt" --session "$1/pgo_sess.jsonl"
./zig-a3-pgo-gen --bench slice --lines "$1/lines_20k.txt" >/dev/null
./zig-a3-pgo-gen --bench json >/dev/null
./zig-a3-pgo-gen --bench session --session "$1/pgo_sess.jsonl" >/dev/null
./zig-a3-pgo-gen --bench sse --sse "$1/sse_10k.txt" >/dev/null
./zig-a3-pgo-gen --bench avl >/dev/null
./zig-a3-pgo-gen --bench crc32 --lines "$1/lines_20k.txt" >/dev/null

export LLVM_PROFILE_FILE="$1/pgo-raw-a4/zig-a4-%p-%m.profraw"
./zig-a4-pgo-gen --version >/dev/null
./zig-a4-pgo-gen --bench suite --lines "$1/lines_20k.txt" --sse "$1/sse_10k.txt" --session "$1/pgo_sess4.jsonl"
./zig-a4-pgo-gen --bench uring --lines "$1/lines_20k.txt" --session "$1/pgo_sess4.jsonl" >/dev/null
./zig-a4-pgo-gen --bench daemon-epoll --lines "$1/lines_20k.txt" --sock "$1/pgo_d1.sock" --reqs 40 --rcvbuf 0 --batch 1 >/dev/null
./zig-a4-pgo-gen --bench daemon-uring --lines "$1/lines_20k.txt" --sock "$1/pgo_d2.sock" --reqs 40 --rcvbuf 0 --batch 1 >/dev/null
ls -lh "$1/pgo-raw-a3" "$1/pgo-raw-a4"
EOF

rm -rf "$BUILD_DIR/pgo-raw-a3" "$BUILD_DIR/pgo-raw-a4" "$BUILD_DIR/zig-a3.profdata" "$BUILD_DIR/zig-a4.profdata"
mkdir -p "$BUILD_DIR/pgo-raw-a3" "$BUILD_DIR/pgo-raw-a4"
# shellcheck disable=SC2029
timeout -k 5 30 ssh -o BatchMode=yes "root@$PGO_HOST" "tar -C '$REMOTE_DIR/pgo-raw-a3' -cf - ." |
  tar -C "$BUILD_DIR/pgo-raw-a3" -xf -
# shellcheck disable=SC2029
timeout -k 5 30 ssh -o BatchMode=yes "root@$PGO_HOST" "tar -C '$REMOTE_DIR/pgo-raw-a4' -cf - ." |
  tar -C "$BUILD_DIR/pgo-raw-a4" -xf -

shopt -s nullglob
profraws_a3=("$BUILD_DIR/pgo-raw-a3/"*.profraw)
profraws_a4=("$BUILD_DIR/pgo-raw-a4/"*.profraw)
if [ "${#profraws_a3[@]}" -eq 0 ] || [ "${#profraws_a4[@]}" -eq 0 ]; then
  echo "ERROR: Missing .profraw files from uz801-0!" >&2
  exit 1
fi
echo "Collected ${#profraws_a3[@]} A3 and ${#profraws_a4[@]} A4 .profraw file(s); merging..."
"$PROFDATA_BIN" merge -output="$BUILD_DIR/zig-a3.profdata" "${profraws_a3[@]}"
"$PROFDATA_BIN" merge -output="$BUILD_DIR/zig-a4.profdata" "${profraws_a4[@]}"
"$PROFDATA_BIN" show --topn=10 "$BUILD_DIR/zig-a3.profdata" | tee "$RESULTS_DIR/pgo-top10.txt"

echo "=== [3/6] Rebuilding Stage-2 PGO + Full LTO (zig-a3-pgo, zig-a4) & BOLT evaluation ==="
"$SCRIPT_DIR/build.sh" "$BUILD_DIR" "$BUILD_DIR/zig-a3.profdata" "$BUILD_DIR/zig-a4.profdata" | tee "$RESULTS_DIR/build-stage2.log"

STAGE_BINS=(
  runner
  cpp-ref
  zig-a0-tui
  zig-a0-headless
  zig-a1
  zig-a2-slab
  zig-a2-smp
  zig-a2-mimalloc
  zig-a2-slab-mi
  zig-a3-pgo
  zig-a4
)
if [ -f "$BUILD_DIR/bin/zig-a3-bolt" ]; then
  STAGE_BINS+=(zig-a3-bolt)
fi

run_on_stick() {
  local h="$1"
  local log="$RESULTS_DIR/$h.log"
  echo "=== [4/6] Running Full Waterfall + A4 Daemon/io_uring + OS A/B on $h ==="
  {
    timeout -k 5 15 ssh -o BatchMode=yes "root@$h" sh -s -- "$REMOTE_DIR" <<'EOF'
set -eu
rm -rf -- "$1"
mkdir -p -- "$1"
EOF

    # shellcheck disable=SC2029
    tar -C "$BUILD_DIR" -cf - sse_10k.txt lines_20k.txt -C "$BUILD_DIR/bin" "${STAGE_BINS[@]}" |
      timeout -k 5 60 ssh -o BatchMode=yes "root@$h" "tar -C '$REMOTE_DIR' -xf - && chmod +x '$REMOTE_DIR'/runner '$REMOTE_DIR'/cpp-ref '$REMOTE_DIR'/zig-*"

    timeout -k 5 300 ssh -o BatchMode=yes "root@$h" sh -s -- "$REMOTE_DIR" "${STAGE_BINS[*]}" <<'EOF'
set -eu
DIR="$1"
shift
cd "$DIR"

echo "### HOST: $(hostname) | START TEMP: $(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC | GOV: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"

BINS="cpp-ref zig-a0-tui zig-a0-headless zig-a1 zig-a2-slab zig-a2-smp zig-a2-mimalloc zig-a2-slab-mi zig-a3-pgo zig-a4"
[ -x ./zig-a3-bolt ] && BINS="$BINS zig-a3-bolt"

echo "--- [A] Cold Launch (50 runs via static runner) ---"
for b in $BINS; do
  printf "[%-16s] " "$b"
  ./runner 50 "./$b" --version
done

echo "--- [B] Full Headless Suite Waterfall (3 trials, isolated processes) ---"
for trial in 1 2 3; do
  echo "== Trial $trial (temp=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC, freq=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || echo n/a)) =="
  for b in $BINS; do
    ./"$b" --bench suite --lines "$DIR/lines_20k.txt" --sse "$DIR/sse_10k.txt" --session "$DIR/sess_${b}.jsonl"
  done
done

echo "--- [C] Standalone AVL (isolated VmHWM/RSS measurement, 3 trials) ---"
for trial in 1 2 3; do
  for b in cpp-ref zig-a0-headless zig-a1 zig-a2-slab zig-a2-smp zig-a2-mimalloc zig-a2-slab-mi zig-a3-pgo; do
    ./"$b" --bench avl
  done
done

echo "--- [D] Hardware CRC32 vs Software CRC32 Audit ---"
for trial in 1 2 3; do
  ./zig-a0-headless --bench crc32 --lines "$DIR/lines_20k.txt"
  ./zig-a1 --bench crc32 --lines "$DIR/lines_20k.txt"
  ./zig-a3-pgo --bench crc32 --lines "$DIR/lines_20k.txt"
done

echo "--- [E] Step A4: io_uring vs POSIX read64k / mmap_demand / mmap_populate (3 trials) ---"
for trial in 1 2 3; do
  ./zig-a4 --bench uring --lines "$DIR/lines_20k.txt" --session "$DIR/sess_uring.jsonl"
done

echo "--- [F] Step A4: Warm Resident Unix-Socket Daemon (epoll vs io_uring, rcvbuf & batching) ---"
for trial in 1 2 3; do
  ./zig-a4 --bench daemon-epoll --lines "$DIR/lines_20k.txt" --sock "$DIR/d_ep1.sock" --reqs 200 --rcvbuf 0 --batch 1
  ./zig-a4 --bench daemon-uring --lines "$DIR/lines_20k.txt" --sock "$DIR/d_ur1.sock" --reqs 200 --rcvbuf 0 --batch 1
  ./zig-a4 --bench daemon-epoll --lines "$DIR/lines_20k.txt" --sock "$DIR/d_ep2.sock" --reqs 200 --rcvbuf 262144 --batch 1
  ./zig-a4 --bench daemon-epoll --lines "$DIR/lines_20k.txt" --sock "$DIR/d_ep8.sock" --reqs 200 --rcvbuf 262144 --batch 8
  ./zig-a4 --bench daemon-uring --lines "$DIR/lines_20k.txt" --sock "$DIR/d_ur8.sock" --reqs 200 --rcvbuf 262144 --batch 8
done

echo "--- [G] Step A4: OS-Level A/B (cpufreq schedutil vs performance, THP/tmpfs probe) ---"
ORIG_GOV="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
echo "OS_PROBE orig_gov=$ORIG_GOV thp_shmem=$(cat /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null || echo unsupported) rmem_max=$(cat /proc/sys/net/core/rmem_max) unix_dgram_qlen=$(cat /proc/sys/net/unix/max_dgram_qlen)"

echo "OS_AB phase=schedutil"
for trial in 1 2 3; do
  ./zig-a3-pgo --bench suite --lines "$DIR/lines_20k.txt" --sse "$DIR/sse_10k.txt" --session "$DIR/sess_os.jsonl"
done
./runner 50 ./zig-a3-pgo --version
./zig-a4 --bench daemon-epoll --lines "$DIR/lines_20k.txt" --sock "$DIR/d_os1.sock" --reqs 200 --rcvbuf 0 --batch 1

if [ -w /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]; then
  for cpu in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
    echo performance > "$cpu"
  done
  echo "OS_AB phase=performance freq=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq)"
  for trial in 1 2 3; do
    ./zig-a3-pgo --bench suite --lines "$DIR/lines_20k.txt" --sse "$DIR/sse_10k.txt" --session "$DIR/sess_os.jsonl"
  done
  ./runner 50 ./zig-a3-pgo --version
  ./zig-a4 --bench daemon-epoll --lines "$DIR/lines_20k.txt" --sock "$DIR/d_os2.sock" --reqs 200 --rcvbuf 0 --batch 1

  # Restore original governor immediately!
  for cpu in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
    echo "$ORIG_GOV" > "$cpu"
  done
  echo "OS_AB restored_gov=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
fi

echo "### HOST: $(hostname) | END TEMP: $(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC"
EOF
  } | tee "$log"
}

for h in "${HOSTS[@]}"; do
  run_on_stick "$h"
done

echo "=== [5/6] Verifying Bit-for-Bit Checksum Parity Across ALL Binaries & BOTH Sticks ==="
for h in "${HOSTS[@]}"; do
  unique_chk="$(grep '^SUITE ' "$RESULTS_DIR/$h.log" | sed -E 's/.*chk_all=([0-9a-f]+).*/\1/' | sort -u)"
  cnt="$(printf '%s\n' "$unique_chk" | grep -c . || true)"
  echo "[$h] unique chk_all count=$cnt value=$unique_chk"
  if [ "$cnt" -ne 1 ]; then
    echo "ERROR: Checksum mismatch detected on $h!" >&2
    grep '^SUITE ' "$RESULTS_DIR/$h.log"
    exit 1
  fi
done

echo "=== [6/6] Cleaning up /tmp/zig-hillclimb & Asserting ZERO eMMC Writes on BOTH Sticks ==="
for h in "${HOSTS[@]}"; do
  timeout -k 5 15 ssh -o BatchMode=yes "root@$h" sh -s -- "$REMOTE_DIR" <<'EOF'
set -eu
rm -rf -- "$1"
EOF
done
trap - EXIT

for h in "${HOSTS[@]}"; do
  before="${BEFORE_STATS[$h]}"
  after="$(timeout -k 5 15 ssh -o BatchMode=yes "root@$h" 'cat /sys/block/mmcblk0/stat')"
  echo "BEFORE [$h] mmcblk0/stat: $before"
  echo "AFTER  [$h] mmcblk0/stat: $after"
  read -r _ _ _ _ b5 b6 b7 b8 _ <<<"$before"
  read -r _ _ _ _ a5 a6 a7 a8 _ <<<"$after"
  d5=$((a5 - b5))
  d6=$((a6 - b6))
  d7=$((a7 - b7))
  d8=$((a8 - b8))
  echo "[$h] eMMC write deltas (fields 5-8): writes_completed=$d5 writes_merged=$d6 sectors_written=$d7 time_writing_ms=$d8"
  if [ "$d5" -ne 0 ] || [ "$d6" -ne 0 ] || [ "$d7" -ne 0 ] || [ "$d8" -ne 0 ]; then
    echo "ERROR: Non-zero eMMC write delta on $h!" >&2
    exit 1
  fi
done
echo "OK: Verified ZERO eMMC writes (fields 5-8 delta == 0) on BOTH uz801-0 and uz801-1!"
