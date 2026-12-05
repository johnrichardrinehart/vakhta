# UZ801 Cortex-A53 Static Benchmark Harness

Head-to-head static `aarch64-linux-musl` (`cortex_a53+crc-crypto`) benchmark
suite comparing **Zig 0.16**, **C++23**, and **Koka 3.2.2** on live Yiming
UZ801 hardware (`root@uz801-0.mycelium.internal`).

## Layout

- `common/gen_sse.c`: Deterministic 10,000-event LLM SSE stream generator.
- `common/runner.c`: Static `CLOCK_MONOTONIC` + `fork`/`execv`/`wait4` startup
  latency harness for W1.
- `zig/src/main.zig`: Zig 0.16 implementation of W1–W4.
- `cpp/src/main.cpp`: C++23 (`-fno-exceptions -fno-rtti`) implementation of W1–W4.
- `koka/src/bench.kk`, `koka/src/bench_ffi.h`, `koka/aarch64-cc.sh`: Koka 3.2.2
  implementation of W1–W4 (plus pure stdlib `w2-sslice` comparison mode) and
  filtered `zig cc` cross-compilation wrapper.
- `build.sh`: Reproducible static cross-build script (resolves toolchains via
  `nix build --no-link` without mutating user profiles) and ELF static check.
- `run-on-uz801.sh`: RAM-only (`/tmp/uz801-bench`) benchmark runner that records
  `/sys/block/mmcblk0/stat` before and after execution and fails on any eMMC
  write.
- `REPORT.md`: Measured hardware results, eMMC zero-write proof, Koka
  cross-compilation findings, and feasibility verdict.

## Usage

```bash
./build.sh /tmp/uz801-bench-build
./run-on-uz801.sh /tmp/uz801-bench-build
rm -rf /tmp/uz801-bench-build
```
