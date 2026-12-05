#!/usr/bin/env bash
# Zero-eMMC benchmark runner for live UZ801 hardware (root@uz801-0.mycelium.internal).
# Stages everything strictly under /tmp/uz801-bench (RAM tmpfs) and asserts
# /sys/block/mmcblk0/stat write counters (fields 5-8) have DELTA == 0.
set -euo pipefail

BUILD_DIR="${1:-/tmp/uz801-bench-build}"
HOST="${UZ801_HOST:-root@uz801-0.mycelium.internal}"
REMOTE_DIR="/tmp/uz801-bench"

for req in runner bench-zig bench-cpp bench-koka sse_10k.txt; do
  if [ ! -f "$BUILD_DIR/$req" ]; then
    echo "Missing build artifact: $BUILD_DIR/$req (run build.sh first)" >&2
    exit 1
  fi
done

echo "=== [1/5] Recording BEFORE /sys/block/mmcblk0/stat and verifying tmpfs ==="
BEFORE_STAT="$(ssh "$HOST" 'cat /sys/block/mmcblk0/stat')"
echo "BEFORE mmcblk0/stat: $BEFORE_STAT"

ssh "$HOST" '
  set -euo pipefail
  echo "Kernel : $(uname -a)"
  echo "CPU    : $(grep -m1 Features /proc/cpuinfo)"
  echo "Freq   : cur=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || echo n/a) max=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq 2>/dev/null || echo n/a) gov=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  echo "Temp   : $(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC"
  echo "RootFS : $(awk "\$2 == \"/\" { print \$3, \$4 }" /proc/mounts)"
  if ! awk "\$2 == \"/\" && \$3 == \"tmpfs\"" /proc/mounts | grep -q .; then
    echo "ABORT: / is not tmpfs!" >&2
    exit 1
  fi
'

cleanup_remote() {
  ssh "$HOST" sh -s -- "$REMOTE_DIR" <<'EOF' >/dev/null 2>&1 || true
rm -rf -- "$1"
EOF
}
trap cleanup_remote EXIT

echo "=== [2/5] Staging static binaries and fixture in RAM ($REMOTE_DIR) ==="
ssh "$HOST" sh -s -- "$REMOTE_DIR" <<'EOF'
set -eu
rm -rf -- "$1"
mkdir -p -- "$1"
EOF
# shellcheck disable=SC2029
tar -C "$BUILD_DIR" -cf - runner bench-zig bench-cpp bench-koka sse_10k.txt |
  ssh "$HOST" "tar -C '$REMOTE_DIR' -xf - && chmod +x '$REMOTE_DIR'/runner '$REMOTE_DIR'/bench-*"

echo "=== [3/5] Running W1 Cold Startup (50 invocations each) ==="
ssh "$HOST" sh -s -- "$REMOTE_DIR" <<'EOF'
set -eu
cd "$1"
for lang in zig cpp koka; do
  ver="$(./bench-"$lang" --version)"
  echo "[$lang] version: $ver"
  out="$(./runner 50 ./bench-"$lang" --version)"
  echo "[$lang] $out"
done
EOF

echo "=== [4/5] Running W2, W3, W4 (isolated fresh processes, 3 trials) ==="
ssh "$HOST" sh -s -- "$REMOTE_DIR" <<'EOF'
set -eu
cd "$1"
for trial in 1 2 3; do
  echo "--- Trial $trial (temp=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC, freq=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || echo n/a)) ---"
  for lang in zig cpp koka; do
    ./bench-"$lang" --bench w2 --sse "$1/sse_10k.txt" --iters 10
  done
  if [ "$trial" -eq 1 ]; then
    ./bench-koka --bench w2-sslice --sse "$1/sse_10k.txt" --iters 10
  fi
  for lang in zig cpp koka; do
    ./bench-"$lang" --bench w3
  done
  for lang in zig cpp koka; do
    ./bench-"$lang" --bench w4
  done
done
echo "End temp=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC"
EOF

echo "=== [5/5] Cleaning up $REMOTE_DIR and asserting ZERO eMMC writes ==="
ssh "$HOST" sh -s -- "$REMOTE_DIR" <<'EOF'
set -eu
rm -rf -- "$1"
EOF
trap - EXIT

AFTER_STAT="$(ssh "$HOST" 'cat /sys/block/mmcblk0/stat')"
echo "AFTER  mmcblk0/stat: $AFTER_STAT"

read -r _ _ _ _ b5 b6 b7 b8 _ <<<"$BEFORE_STAT"
read -r _ _ _ _ a5 a6 a7 a8 _ <<<"$AFTER_STAT"
d5=$((a5 - b5))
d6=$((a6 - b6))
d7=$((a7 - b7))
d8=$((a8 - b8))
echo "eMMC write deltas (fields 5-8): writes_completed=$d5 writes_merged=$d6 sectors_written=$d7 time_writing_ms=$d8"
if [ "$d5" -ne 0 ] || [ "$d6" -ne 0 ] || [ "$d7" -ne 0 ] || [ "$d8" -ne 0 ]; then
  echo "ERROR: Non-zero eMMC write delta detected!" >&2
  exit 1
fi
echo "OK: Verified ZERO eMMC writes (fields 5-8 delta == 0)."
