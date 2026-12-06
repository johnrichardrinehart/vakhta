# Zig 0.16 UZ801 Performance Hill-Climb (`bench/zig-hillclimb`)

Reproducible static `aarch64-linux-musl` (`-mcpu=cortex_a53+crc-crypto`)
benchmark suite measuring a step-by-step Zig 0.16 optimization ladder against a
C++23 NEON reference on physical Yiming UZ801 hardware with zero eMMC writes.

## Directory Layout

- `common/gen_fixtures.c` — generates deterministic `sse_10k.txt` and `lines_20k.txt`.
- `common/runner.c` — static cold-start `fork`/`execv`/`wait4` latency harness.
- `cpp/main.cpp` — C++23 NEON reference (`cpp-ref`).
- `zig/` — Zig 0.16 harness (`build.zig`, `src/main.zig`, `src/simd.zig`,
  `src/workloads.zig`, `src/daemon_uring.zig`, `src/tui_diag.zig`) covering
  Steps `A0` (`-Dtui=false` vs. `-Dtui=true`) through `A4` (`io_uring` + warm
  Unix-socket daemon).
- `build.sh` — builds static `aarch64-linux-musl` binaries, `mimalloc`,
  `compiler-rt` profile runtime, Stage-1/Stage-2 LLVM IR PGO, `llvm-bolt` check,
  and runs static ELF + NEON/`crc32`/zero-crypto disassembly audits.
- `run-hillclimb.sh` — executes Stage-1 PGO collection on `uz801-0`, rebuilds
  Stage-2 PGO, runs the full waterfall + OS A/B on both `uz801-0` and `uz801-1`
  strictly in RAM (`/tmp/zig-hillclimb`), restores OS knobs, and asserts
  `/sys/block/mmcblk0/stat` fields 5–8 delta == 0 on both sticks.
- `REPORT.md` — full measured waterfall tables, disassembly proofs, zero-eMMC
  proofs, and OS/harness design recommendations.

## Usage

```bash
./bench/zig-hillclimb/build.sh /tmp/zig-hillclimb-build
./bench/zig-hillclimb/run-hillclimb.sh /tmp/zig-hillclimb-build /tmp/zig-hillclimb-results
```
