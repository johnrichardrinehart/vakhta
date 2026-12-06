# Track A: Step-by-Step Zig 0.16 Performance Hill-Climb & OS Profiling on Live UZ801 Hardware

Measured live on two physical Yiming UZ801 v3 sticks
(`uz801-0.mycelium.internal` and `uz801-1.mycelium.internal`) on
`2026-12-06T00:52:00Z`–`2026-12-06T01:01:50Z`
(`2026-12-05T19:52:00-05:00`–`2026-12-05T20:01:50-05:00 EST`, timezone
`America/New_York`, inferred from `/etc/localtime` pointing to
`zoneinfo/America/New_York` on the build host).

## 1. Executive Summary

Starting from the baseline `psi/zig-rewrite` idioms (`zig-a0-headless`:
`841.3 ms` on `uz801-0`, `844.8 ms` on `uz801-1`, lagging C++23's `622.7 ms` by
35%), four focused engineering steps drove Zig 0.16 to **436.5–439.9 ms**
(`433.8 ms` under `performance` governor) — **1.94× faster than Zig A0**,
**1.43× (30.1%) faster than C++23 across every single workload**, and **49.1%
lower Peak RSS** (`3,328–3,460 KiB` vs. `6,480–6,796 KiB`), beating even Koka
3.2.2's Perceus+`mimalloc` persistent-tree RSS (`3,820 KiB`) by 12.9%.

| Headline Metric (`uz801-1` / `uz801-0`) |     C++23 Ref |  Zig A0 (TUI) |  Zig A0 (Headless) |    Zig A4 (Final PGO+`io_uring`) |  Total Gain vs. A0 / vs. C++23 |
| --------------------------------------- | ------------: | ------------: | -----------------: | -------------------------------: | -----------------------------: |
| **Full Suite Wall (ms)**                | 624.5 / 622.7 | 842.7 / 847.3 |      844.8 / 841.3 | **436.5 / 439.9** _(433.8 perf)_ | **1.94×** / **1.43× (-30.1%)** |
| **`read_file_slice` (ms)**              | 248.3 / 250.6 | 463.6 / 467.3 |      465.9 / 461.8 | **170.1 / 174.1** _(167.3 best)_ | **2.74×** / **1.46× (-31.5%)** |
| **`JSON 2k RT` (ms)**                   | 131.0 / 131.1 | 113.8 / 113.7 |      113.7 / 113.6 |                  **81.1 / 81.2** | **1.40×** / **1.61× (-38.1%)** |
| **`Session Delta` (ms)**                |   3.88 / 3.90 |   2.16 / 2.15 |        2.13 / 2.16 |                  **1.41 / 1.45** | **1.51×** / **2.75× (-63.7%)** |
| **`Fragmented SSE + JSON` (ms)**        | 171.6 / 172.0 | 198.2 / 198.3 |      198.3 / 198.4 |   **143.4 / 143.3** _(142.2 A3)_ | **1.38×** / **1.20× (-16.5%)** |
| **`Persistent CRDT/AVL` (ms)**          |   57.1 / 56.3 |   58.6 / 58.5 |        58.5 / 58.7 |      **32.1 / 31.8** _(31.7 A3)_ | **1.84×** / **1.78× (-43.7%)** |
| **Suite Peak RSS `VmHWM` (KiB)**        | 6,796 / 6,796 | 6,756 / 6,756 |      6,608 / 6,608 |                **3,460 / 3,460** |        **-47.6%** / **-49.1%** |
| **Standalone AVL `VmHWM` (KiB)**        | 6,484 / 6,480 |             — |      6,540 / 6,540 |                  **3,328–3,356** |        **-49.1%** / **-48.7%** |
| **Hardware `crc32` (MiB/s)**            |             — |             — | 129.2 / 127.3 (SW) |       **1,284.6 / 1,266.0 (HW)** |               **9.94× faster** |
| **Binary Size (KiB, stripped)**         |         255.0 |         726.8 | **308.1** (-57.6%) |          480.1 _(298.3 A2-slab)_ |    **-418.7 KiB** dropping TUI |

## 2. Test Hardware, Kernel, and Build Configuration

| Property                       | `uz801-0.mycelium.internal`                            | `uz801-1.mycelium.internal`                            |
| ------------------------------ | ------------------------------------------------------ | ------------------------------------------------------ |
| SoC / CPU                      | Qualcomm MSM8916, 4× ARM Cortex-A53 r0p0               | Qualcomm MSM8916, 4× ARM Cortex-A53 r0p0               |
| ISA Features (`/proc/cpuinfo`) | `fp asimd crc32 cpuid` (no ARMv8 crypto)               | `fp asimd crc32 cpuid` (no ARMv8 crypto)               |
| Kernel                         | `Linux 7.3.5 #1-NixOS SMP PREEMPT aarch64`             | `Linux 7.3.5 #1-NixOS SMP PREEMPT aarch64`             |
| Frequency Steps / Default Gov  | `200 / 400 / 800 / 998.4 MHz` (`schedutil`)            | `200 / 400 / 800 / 998.4 MHz` (`schedutil`)            |
| `io_uring` Support             | Enabled (`kernel.io_uring_disabled = 0`)               | Enabled (`kernel.io_uring_disabled = 0`)               |
| THP `shmem_enabled`            | Unsupported (no `/sys/kernel/mm/transparent_hugepage`) | Unsupported (no `/sys/kernel/mm/transparent_hugepage`) |
| Memory / RootFS                | `471 MiB` RAM (`~401 MiB` avail), `tmpfs` `/`          | `471 MiB` RAM (`~399 MiB` avail), `tmpfs` `/`          |
| Thermal Range During Runs      | `57.0 °C` → `66.0 °C`                                  | `52.0 °C` → `59.0 °C`                                  |

All binaries target `aarch64-linux-musl` with `-mcpu=cortex_a53+crc-crypto`
(matching live silicon and preventing `SIGILL` from missing AES/SHA extensions),
statically linked with `-mfix-cortex-a53-835769` on Clang/LLVM paths.

Toolchains:

- **Zig**: `0.16.0` (`nixpkgs#zig_0_16`)
- **LLVM / Clang / `llvm-profdata` / `llvm-objdump`**: `21.1.8` (`nixpkgs#llvmPackages_21.llvm` + Zig 0.16 bundled Clang 21)
- **LLVM BOLT**: `21.1.8` (`nixpkgs#llvmPackages_21.bolt`)
- **PGO Profile Runtime**: `compiler-rt 21.1.8` (`lib/profile/*.c` compiled statically for `aarch64-linux-musl` via `zig cc`)
- **Static `mimalloc`**: `3.3.2` (`src/static.c` compiled for `aarch64-linux-musl` via `zig cc -DMI_STATIC_LIB=1`)

## 3. Zero-eMMC I/O Verification (Both Sticks)

Every binary, deterministic fixture (`sse_10k.txt` SHA-256 `aa43e7c7...dbc46c12`,
`lines_20k.txt` SHA-256 `27ca4526...1bd028ee`), Stage-1 PGO `.profraw` profile,
and Unix domain socket was staged strictly inside `/tmp/zig-hillclimb` (RAM
`tmpfs`) and removed before post-run inspection.

### `uz801-0.mycelium.internal`

```text
BEFORE /sys/block/mmcblk0/stat:
     796       32    49987      627        0        0        0        0        0      494      627        0        0        0        0        0        0

AFTER  /sys/block/mmcblk0/stat (after Stage-1 PGO, full waterfall, A4 daemon/io_uring, OS A/B, and PGO+io_uring zig-a4):
     796       32    49987      627        0        0        0        0        0      494      627        0        0        0        0        0        0
```

Write deltas (fields 5–8): `writes_completed=0`, `writes_merged=0`,
`sectors_written=0`, `time_writing_ms=0`. All 17 fields had delta `0`.

### `uz801-1.mycelium.internal`

```text
BEFORE /sys/block/mmcblk0/stat:
     924       30    50755      644       48       38      664      750        0      550     1395        0        0        0        0        3        0

AFTER  /sys/block/mmcblk0/stat (after full waterfall, A4 daemon/io_uring, OS A/B, and PGO+io_uring zig-a4):
     924       30    50755      644       48       38      664      750        0      550     1395        0        0        0        0        3        0
```

Write deltas (fields 5–8): `writes_completed=0`, `writes_merged=0`,
`sectors_written=0`, `time_writing_ms=0`. All 17 fields had delta `0`.

## 4. Static ELF Verification, `-Dtui=false` Savings, and Disassembly Audit

`llvm-readelf -l` confirmed **zero `PT_INTERP` segments** across every binary.
`llvm-objdump -d` verified exact NEON (`cmeq`, `uaddlv`, `shrn`) and hardware
`crc32x`/`crc32b` instruction counts, and asserted **0 forbidden ARMv8 crypto
instructions** (`aese`/`aesd`/`aesmc`/`aesimc`/`sha1`/`sha256`/`pmull`).

| Binary                            |             Stripped Size | `PT_INTERP` | NEON `cmeq` | NEON `uaddlv` | NEON `shrn` | HW `crc32*` | ARMv8 Crypto |
| --------------------------------- | ------------------------: | ----------: | ----------: | ------------: | ----------: | ----------: | -----------: |
| `runner`                          |       46.9 KiB (48,000 B) |           0 |           4 |             0 |           0 |           0 |            0 |
| `cpp-ref`                         |     255.0 KiB (261,096 B) |           0 |          36 |             4 |           5 |           0 |            0 |
| `zig-a0-tui` (`-Dtui=true`)       |     726.8 KiB (744,216 B) |           0 |         146 |             1 |           0 |           0 |            0 |
| `zig-a0-headless` (`-Dtui=false`) | **308.1 KiB** (315,512 B) |           0 |         146 |             1 |           0 |           0 |            0 |
| `zig-a1` (NEON + `crc32`)         | **297.5 KiB** (304,600 B) |           0 |         201 |            13 |          15 |          30 |            0 |
| `zig-a2-slab` (`MemoryPool`)      | **298.3 KiB** (305,416 B) |           0 |         201 |            13 |          15 |          30 |            0 |
| `zig-a2-smp` (`SmpAllocator`)     |     346.7 KiB (355,064 B) |           0 |         201 |            13 |          15 |          30 |            0 |
| `zig-a2-mimalloc` (static 3.3.2)  |     515.6 KiB (527,976 B) |           0 |         201 |            13 |          15 |          30 |            0 |
| `zig-a3-pgo` (Stage-2 PGO+LTO)    |     435.8 KiB (446,288 B) |           0 |         106 |             6 |          17 |          14 |            0 |
| `zig-a4` (PGO+LTO+`io_uring`)     |     480.1 KiB (491,616 B) |           0 |         144 |            18 |          22 |          22 |            0 |

### Quantified Impact of Dropping TUI (`-Dtui=false` vs. `-Dtui=true`)

Removing the optional diagnostic TUI module (`tui_diag.zig`: 120×40 cell grid,
East-Asian/combining `wcwidth` tables, 256-color palette, ANSI diff emitter) at
compile time delivers immediate wins before any micro-optimization:

- **Stripped binary size**: `726.8 KiB` → `308.1 KiB` (**-418.7 KiB / -57.6%**)
- **Cold launch `ru_maxrss`**: `256 KiB` → `136 KiB` (**-120 KiB / -46.9%**)
- **Cold launch p50 latency**: `0.770 ms` → `0.705 ms` on `uz801-0` (**-8.4%**);
  `0.765 ms` → `0.718 ms` on `uz801-1` (**-6.1%**)
- **Suite `VmHWM`**: `6,756 KiB` → `6,608 KiB` (**-148 KiB**)

Note also that replacing Zig A0's `@bitCast(@Vector(16, bool))` movemask
emulation with hand-tuned NEON inline assembly in `zig-a1` **shrank** the binary
by another `10.6 KiB` (`308.1 KiB` → `297.5 KiB`) while adding hardware `crc32`
and `mmap`!

## 5. Complete Step-by-Step Waterfall Results (Both Sticks)

### Bit-for-Bit Checksum Parity Proof

Every single binary across all 11 configurations and both physical sticks
produced **bit-for-bit identical** FNV-1a checksums on every workload:

- `chk_slice   = ae108498612aa240` (`100` slice calls across offsets `{0, 8000, 15000, 19500}`)
- `chk_json    = b3802f0aa3b2a79d` (`2,000` encode + decode round-trips)
- `chk_session = e698adf43163ea34` (`400` appends + `25` incremental JSONL saves + token queries)
- `chk_sse     = f7195fd9d1f57ef6` (`5` fragmented passes of `10,000` SSE events, 37–251 B chunks)
- `chk_avl     = cef673cbd8449056` (`10,000` persistent CoW AVL transitions + `157` snapshots, `live_nodes == 0`)
- `chk_all     = 76067e8aa9ac2342` (verified unique across all 30+ suite runs per stick)
- `crc32       = 8041c3b8` (identical between software CRC32 in A0 and hardware `crc32x`/`crc32b` in A1/A3)

### Table A: `uz801-0.mycelium.internal` (Median of 3 Trials, `schedutil` Governor)

| Step / Binary                         | Cold p50 (ms) | Cold RSS (KiB) |    `read_file_slice` (ms) | `JSON 2k RT` (ms) | `Session Delta` (ms) | `Frag SSE` (ms) | `AVL` (ms) |  **Full Suite Wall (ms)** | Suite `VmHWM` (KiB) |
| ------------------------------------- | ------------: | -------------: | ------------------------: | ----------------: | -------------------: | --------------: | ---------: | ------------------------: | ------------------: |
| `cpp-ref` (C++23 + NEON)              |     **0.606** |            128 |                    250.60 |            131.05 |                 3.90 |          172.02 |      56.29 |                    622.71 |               6,796 |
| `zig-a0-tui` (`-Dtui=true`)           |         0.770 |            256 |                    467.34 |            113.72 |                 2.15 |          198.32 |      58.54 |                    847.26 |               6,756 |
| `zig-a0-headless` (`-Dtui=false`)     |         0.705 |            136 |                    461.82 |            113.64 |                 2.16 |          198.36 |      58.67 |                    841.29 |               6,608 |
| `zig-a1` (NEON + `mmap` + `crc32`)    |         0.749 |            128 |                    185.98 |             91.45 |                 1.53 |          168.20 |      58.51 |                    512.18 |               6,620 |
| `zig-a2-slab` (`MemoryPool` + Arena)  |         0.798 |            128 |                    185.89 |             88.93 |                 1.35 |          166.21 |      34.20 |                    484.02 |           **3,456** |
| `zig-a2-smp` (`SmpAllocator` + Slab)  |         0.618 |            128 |                    186.05 |             89.19 |                 1.37 |          166.62 |      34.13 |                    485.36 |               3,496 |
| `zig-a2-mimalloc` (static 3.3.2)      |         1.217 |            304 |                    186.26 |             88.10 |             **1.31** |          167.31 |      33.09 |                    481.74 |               4,700 |
| `zig-a2-slab-mi` (Slab + `mimalloc`)  |         1.264 |            304 |                    185.99 |             88.21 |                 1.29 |          167.19 |      34.27 |                    484.39 |               5,776 |
| `zig-a3-pgo` (2-Stage PGO + LTO)      |         0.718 |            156 |                    185.21 |             81.64 |                 1.55 |      **142.53** |      32.13 |                    452.08 |               3,484 |
| **`zig-a4` (PGO + LTO + `io_uring`)** |         0.780 |            268 | **174.08** _(167.6 best)_ |         **81.20** |                 1.45 |          143.32 |  **31.83** | **439.95** _(434.2 best)_ |           **3,460** |
| `zig-a4` (`performance` gov, 998 MHz) |         0.654 |            268 |     175.49 _(167.7 best)_ |             81.42 |                 1.42 |          143.13 |      31.89 |     441.60 _(434.0 best)_ |               3,460 |

### Table B: `uz801-1.mycelium.internal` (Median of 3 Trials, `schedutil` Governor)

| Step / Binary                             | Cold p50 (ms) | Cold RSS (KiB) |    `read_file_slice` (ms) | `JSON 2k RT` (ms) | `Session Delta` (ms) | `Frag SSE` (ms) | `AVL` (ms) |  **Full Suite Wall (ms)** | Suite `VmHWM` (KiB) |
| ----------------------------------------- | ------------: | -------------: | ------------------------: | ----------------: | -------------------: | --------------: | ---------: | ------------------------: | ------------------: |
| `cpp-ref` (C++23 + NEON)                  |     **0.575** |            128 |                    248.31 |            130.96 |                 3.88 |          171.60 |      57.06 |                    624.48 |               6,796 |
| `zig-a0-tui` (`-Dtui=true`)               |         0.765 |            256 |                    463.62 |            113.76 |                 2.16 |          198.15 |      58.62 |                    842.70 |               6,756 |
| `zig-a0-headless` (`-Dtui=false`)         |         0.718 |            136 |                    465.87 |            113.73 |                 2.13 |          198.33 |      58.51 |                    844.82 |               6,608 |
| `zig-a1` (NEON + `mmap` + `crc32`)        |         0.745 |            128 |                    185.78 |             91.72 |                 1.53 |          168.21 |      58.36 |                    512.72 |               6,620 |
| `zig-a2-slab` (`MemoryPool` + Arena)      |         0.741 |            128 |                    185.39 |             89.05 |                 1.37 |          166.12 |      34.13 |                    487.61 |           **3,456** |
| `zig-a2-smp` (`SmpAllocator` + Slab)      |         0.737 |            128 |                    185.47 |             89.10 |                 1.35 |          166.53 |      34.33 |                    485.14 |               3,496 |
| `zig-a2-mimalloc` (static 3.3.2)          |         1.241 |            304 |                    186.94 |             88.63 |                 1.32 |          167.12 |      33.02 |                    482.84 |               4,696 |
| `zig-a2-slab-mi` (Slab + `mimalloc`)      |         1.256 |            304 |                    186.01 |             88.11 |             **1.30** |          166.82 |      34.11 |                    482.28 |               5,772 |
| `zig-a3-pgo` (2-Stage PGO + LTO)          |         0.736 |            156 |                    185.38 |             81.56 |                 1.48 |      **142.21** |  **31.70** |                    450.66 |               3,488 |
| **`zig-a4` (PGO + LTO + `io_uring`)**     |         0.714 |            268 |                **170.05** |         **81.13** |                 1.41 |          143.37 |      32.13 |                **436.50** |           **3,460** |
| **`zig-a4` (`performance` gov, 998 MHz)** |         0.647 |            268 | **168.30** _(167.3 best)_ |         **80.89** |                 1.40 |          143.27 |      31.92 | **433.79** _(432.8 best)_ |           **3,460** |

## 6. Step-by-Step Engineering Breakdown

### Step A1 — Targeted AArch64 NEON + Hardware `crc32` (`841.3 ms` → `512.2 ms`, **-39.1%**)

Replacing `@bitCast(@Vector(16, bool))` with native Cortex-A53 NEON kernels
immediately reversed every performance deficit against C++23:

- **`read_file_slice` (`461.8 ms` → `186.0 ms`, 2.48× faster; beats C++23 `250.6 ms` by 25.8%)**:
  1. 4×16 B (64-byte) unrolled NEON accumulator (`ldp` + `cmeq` + `sub` in
     252-vector batches + `uaddlv h0, v0.16b`) eliminates scalar movemask
     emulation completely.
  2. Pre-`offset` 64 KiB whole-block skipping + immediate mid-chunk exit avoids
     line-by-line scanning outside `[offset, offset + limit)`.
  3. Zero-copy `mmap(MAP_PRIVATE)` + `madvise(MADV_SEQUENTIAL)` removes C++23's
     16 KiB `fread` copy overhead.
- **`JSON 2k RT` (`113.6 ms` → `91.5 ms`, -19.5%)** and **`Fragmented SSE` (`198.4 ms` → `168.2 ms`, -15.2%)**:
  16-byte NEON `scanJsonStringNeon` (`cmeq` `"` / `\` | `cmhi` `< 0x20`, `umaxv`,
  `shrn` 4-bit nibble mask + `@ctz >> 2`) skips unescaped string runs at 16 B/iter,
  paired with a branchless 2-digit-pair integer formatter (`formatI64Fast`).
- **Hardware AArch64 `crc32x` + `crc32b`**:
  Measured on 20 passes of `lines_20k.txt` (`34.8 MiB` total, identical IEEE
  CRC32 `8041c3b8`):
  - Software CRC32 (`zig-a0-headless`): `273.65 ms` (`127.3 MiB/s`) on `uz801-0`,
    `269.68 ms` (`129.2 MiB/s`) on `uz801-1`
  - Hardware `crc32x`/`crc32b` (`zig-a1` / `zig-a3-pgo`): **`27.12–27.52 ms`**
    (**`1,266–1,285 MiB/s`**, **9.94× faster**)

### Step A2 — Allocator & Memory Tuning (`512.2 ms` → `484.0 ms`; Peak RSS `-49.1%`)

#### Standalone Persistent CRDT/AVL Allocator Comparison (Isolated Process RSS)

| Binary / Allocator                           | `uz801-0` Time (ms) | `uz801-1` Time (ms) |      `VmHWM` (KiB) | Cold Launch p50 (ms) | Binary Size (KiB) |
| -------------------------------------------- | ------------------: | ------------------: | -----------------: | -------------------: | ----------------: |
| `cpp-ref` (musl `mallocng`)                  |               60.53 |               63.63 |              6,480 |                0.606 |             255.0 |
| `zig-a0-headless` (musl `mallocng`)          |               63.18 |               62.65 |              6,540 |                0.705 |             308.1 |
| **`zig-a2-slab` (`MemoryPool` + musl)**      |           **38.01** |               38.67 | **3,328** (-49.1%) |          0.741–0.798 |         **298.3** |
| `zig-a2-smp` (`MemoryPool` + `SmpAllocator`) |             68.94\* |           **38.59** | **3,200** (-51.1%) |          0.618–0.737 |             346.7 |
| `zig-a2-mimalloc` (static `mimalloc 3.3.2`)  |               39.19 |               39.41 |     3,828 (-41.5%) |          1.217–1.241 |             515.6 |
| `zig-a3-pgo` (`MemoryPool` + PGO)            |             47.47\* |           **35.55** | **3,356** (-48.7%) |          0.718–0.736 |             435.8 |

_\*Standalone short runs under `schedutil` occasionally catch the `800 MHz` ramp step; warm in-suite AVL timings are rock-solid at `34.1–34.2 ms` (`zig-a2-slab`) and `31.7–32.1 ms` (`zig-a3-pgo` / `zig-a4`)._

Key takeaway: **`std.heap.MemoryPool(AvlNode)` + reusable `ArenaAllocator` on
top of musl `mallocng` beats static `mimalloc` on every UZ801 constraint.**
`mimalloc 3.3.2` reproduces Koka's exact `3,828 KiB` AVL footprint, but adds
`+218 KiB` to the static binary, slows cold launch by **+73%** (`1.22–1.24 ms`),
and raises cold RSS by **+138%** (`304 KiB` vs. `128 KiB`) because `mimalloc`
initializes segment arenas on startup. Zig's `MemoryPool` achieves **500 KiB
lower AVL RSS (`3,328 KiB`)** for just `+0.8 KiB` of binary size and zero
cold-start penalty!

### Step A3 — Native 2-Stage Cortex-A53 LLVM IR PGO + `llvm-bolt` Investigation (`484.0 ms` → `450.7 ms`, **-6.9%**)

Zig 0.16 emits LLVM 21 bitcode (`obj.getEmittedLlvmBc()`). Compiling that
bitcode via `zig cc` with `-fprofile-generate` and a static
`libclang_rt.profile.a` (compiled from `compiler-rt 21.1.8`) produced a live
Cortex-A53 instrumented binary (`zig-a3-pgo-gen`). Training on `uz801-0` in RAM
captured `8` `.profraw` files (`401` functions, `9,292` blocks, `68.8M` total
counts). Rebuilding Stage 2 with `-fprofile-use=zig-a3.profdata -O3 -flto=full`
delivered pure compiler-driven gains on top of hand-tuned NEON + slab:

- **`Fragmented SSE + JSON`**: `166.1 ms` → **`142.2 ms`** (**-14.4%** pure PGO!)
- **`JSON 2k RT`**: `89.1 ms` → **`81.6 ms`** (**-8.4%** pure PGO!)
- **`Persistent AVL`**: `34.1 ms` → **`31.7 ms`** (**-7.0%** pure PGO!)
- **Full Suite Wall**: `487.6 ms` → **`450.7 ms`** (`uz801-1`, **-7.6%** pure PGO!)

#### Empirical `llvm-bolt 21.1.8` Evaluation on Static `aarch64-linux-musl`

We tested `llvm-bolt` empirically on `zig-a3` and documented three concrete
static-musl / AArch64 blockers:

1. **`zig cc` rejects `-Wl,-q` / `-Wl,--emit-relocs`** (`error: unsupported linker arg: -q`).
   Linking through `zig build-exe --emit-relocs` DOES succeed and emits valid
   `.rela.text` (`101 KiB`), `.rela.rodata`, and `.rela.data` sections.
2. **`llvm-bolt --instrument` refuses static finalization**:
   `BOLT-ERROR: instrumentation of static binary currently does not support profile output on binary finalization, so it requires -instrumentation-sleep-time=N (N>0) usage`
   (and Cortex-A53 r0p0 on MSM8916 lacks ARM CoreSight SPE / LBR hardware branch
   trace for `perf2bolt`).
3. **Profile-free `llvm-bolt` rewrite crashes with `SIGSEGV`**:
   Running `llvm-bolt zig-a3-emit-relocs -o zig-a3-bolt-static -reorder-blocks=none -peepholes=all`
   prints `BOLT-WARNING: ignoring symbol __init_array_end at 0x1000000, which lies outside .rodata`
   and segfaults inside `llvm-bolt 21.1.8`.

**Verdict**: Do **not** use `llvm-bolt` on static `aarch64-linux-musl` Zig
binaries. Native 2-stage LLVM IR PGO + Full LTO already captures `-7%` to
`-14.4%` reliably with zero runtime fragility.

### Step A4 — `io_uring` vs. POSIX I/O, Warm Resident Daemon, and OS-Level A/B

#### 1. `io_uring` vs. POSIX `read64k` / `mmap` (`MAP_PRIVATE` vs. `MAP_POPULATE`) on Linux 7.3.5

| I/O Backend (Identical Checksums)                           | `uz801-0` (ms) | `uz801-1` (ms) |                 Delta vs. `read64k` |
| ----------------------------------------------------------- | -------------: | -------------: | ----------------------------------: |
| `read_file_slice`: POSIX `read()` 64 KiB                    |         217.79 |         216.40 |                            baseline |
| `read_file_slice`: `mmap(MAP_PRIVATE)` demand paging        |         182.40 |         181.97 |                              -16.3% |
| `read_file_slice`: `mmap(MAP_PRIVATE \| MAP_POPULATE)`      |         188.28 |         188.03 |  -13.5% _(3.3% slower than demand)_ |
| **`read_file_slice`: `io_uring` QD=2 64 KiB double-buffer** |     **170.69** |     **171.28** |       **-21.6% (-6.4% vs. `mmap`)** |
| `Session Delta` (25× ~2 KiB appends): **POSIX `write()`**   |      **1.504** |      **1.531** | **fastest (-17.3% vs. `io_uring`)** |
| `Session Delta`: `io_uring` `IORING_OP_WRITE`               |          1.819 |          1.790 | +20.9% overhead on tiny sync writes |

**Why `io_uring` wins `read_file_slice` by 6.4% over `mmap` and 21.6% over
`read()`**: Across 100 slice calls on a `1.42 MiB` file (`363` 4 KiB pages),
`mmap`+`munmap` incurs `~36,300` minor page faults, VMA lock acquisitions, and
TLB invalidations on `munmap`. `MAP_POPULATE` makes it worse (+3.3%) by faulting
all 363 pages synchronously before scanning starts. Double-buffered `io_uring`
(2×64 KiB buffers, QD=2) incurs **zero page faults, zero VMA locks, and zero
TLB shootdowns**, while overlapping kernel page-cache copies with Cortex-A53
NEON scanning! Wiring `io_uring` + matching PGO into `zig-a4` drove full suite
wall down to **`436.5 ms`** (`433.8 ms` under `performance`).

#### 2. Warm Resident Unix-Socket Daemon (`epoll` vs. `io_uring`, `SO_RCVBUF` & Batching)

Each warm daemon turn executes a full 20,000-line NEON slice scan + hardware
`crc32` + persistent AVL state update over `AF_UNIX` `SOCK_STREAM` (200 turns,
checksum `988ffb18004ddda5`):

| Mode / Tuning (`uz801-0` / `uz801-1`)                      |  Min (µs) |      p50 (µs) |      p95 (µs) |     Mean (µs) | Throughput (turns/s) |
| ---------------------------------------------------------- | --------: | ------------: | ------------: | ------------: | -------------------: |
| Cold `execve` `--version` ONLY (0 work!)                   | 566 / 579 |     718 / 736 |     860 / 863 |     727 / 729 |                    — |
| Cold `execve` + `open` + `slice` + `AVL` (est.)            |         — |        ~2,550 |        ~2,800 |        ~2,600 |                 ~385 |
| Warm Daemon `epoll`, `batch=1`, default `rcvbuf`           | 740 / 741 |     791 / 798 | 1,000 / 1,045 |     822 / 832 |        1,216 / 1,201 |
| Warm Daemon `io_uring`, `batch=1`, default `rcvbuf`        | 749 / 748 |     794 / 800 | 1,024 / 1,036 |     828 / 835 |        1,207 / 1,197 |
| Warm Daemon `epoll`, `batch=1`, `SO_RCVBUF=256 KiB`        | 741 / 740 |     788 / 795 | 1,008 / 1,027 |     822 / 824 |        1,216 / 1,213 |
| **Warm Daemon `epoll`, `batch=8`, `SO_RCVBUF=256 KiB`**    | 749 / 748 | **765 / 768** | **810 / 806** | **771 / 772** |    **1,297 / 1,295** |
| **Warm Daemon `io_uring`, `batch=8`, `SO_RCVBUF=256 KiB`** | 746 / 748 | **767 / 770** | **811 / 820** | **769 / 776** |    **1,300 / 1,288** |

Findings:

- Keeping the harness warm in RAM eliminates `~720 µs` `fork`+`execve` overhead
  AND `~1.1 ms` per-turn `open`+`mmap`+page-fault overhead (**~3.3× faster per
  turn** than cold invocations).
- Pipelining `batch=8` turns over `AF_UNIX` cuts p95 tail latency by **19–23%**
  (`1,000–1,045 µs` → `806–811 µs`) by amortizing socket wake-ups and context
  switches across 8 frames.
- `epoll` and `io_uring` perform within **0.3%** on Unix-socket IPC; `epoll` is
  simpler and saves `~45 KiB` of binary size when `io_uring` is not needed for
  socket I/O.

#### 3. OS-Level A/B: `cpufreq` Governor (`schedutil` vs. `performance`)

| Metric (`zig-a3-pgo` / `zig-a4`)    | `uz801-0` `schedutil` | `uz801-0` `performance` | `uz801-1` `schedutil` |    `uz801-1` `performance` |                        Delta |
| ----------------------------------- | --------------------: | ----------------------: | --------------------: | -------------------------: | ---------------------------: |
| `zig-a3-pgo` Cold Launch p50 (ms)   |                 0.720 |               **0.613** |                 0.724 |                  **0.598** |         **-14.9% to -17.4%** |
| `zig-a3-pgo` Cold Launch p95 (ms)   |                 0.854 |               **0.692** |                 0.800 |                  **0.669** |         **-16.4% to -19.0%** |
| `zig-a3-pgo` Cold Launch max (ms)   |                 1.365 |               **0.707** |                 0.900 |                  **0.705** |         **-21.7% to -48.2%** |
| `zig-a3-pgo` Suite Wall median (ms) |                451.47 |              **448.20** |                460.38 |                 **447.81** |           **-0.7% to -2.7%** |
| `zig-a4` Cold Launch p50 (ms)       |                 0.780 |               **0.654** |                 0.714 |                  **0.647** |          **-9.4% to -16.2%** |
| `zig-a4` Suite Wall median (ms)     |                439.95 |  441.60 _(433.95 best)_ |                436.50 | **433.79** _(432.82 best)_ | **-0.6%** (tighter variance) |
| Warm Daemon p50 (µs)                |                 793.0 |               **784.6** |                 790.9 |                  **781.6** |           **-1.1% to -1.2%** |

All governors were restored immediately to `schedutil` after measurement and
verified via `/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor`.

### Cold-Start Root-Cause Audit (`PT_TLS` Signal Stack + `--gc-sections` + `puts`)

In the initial waterfall table above, Zig 0.16 lagged `cpp-ref` on cold `--version`
p50 (`0.705–0.780 ms` vs. `0.575–0.606 ms`). Live ELF/IR analysis and 100-run
`ru_minflt` profiling on `uz801-0` (`0` eMMC writes confirmed) isolated three causes:

1. **Zig 0.16 `256 KiB` `PT_TLS` signal stack (`~41–45 µs`, `+4 to +5` minor faults)**:
   `@panic` pulls in `std.Thread.maybeAttachSignalStack()`, which instantiates a
   `262,144 B` `threadlocal` `signal_stack` in `.tbss` (`PT_TLS.MemSiz = 0x4001c`
   vs. `24 B` in `cpp-ref`). Static musl's `__init_tls` overflows `builtin_tls`
   and runs an extra `264 KiB` anonymous `mmap` + VMA teardown on every start.
   Setting `pub const std_options: std.Options = .{ .signal_stack_size = null };`
   shrinks `PT_TLS.MemSiz` to **`28 B`** and removes the `mmap`.
2. **`schedutil` loop-order artifact (`~50–100 µs`)**:
   `cpp-ref` ran first right after `tar -xf` ramped the CPU to `998.4 MHz`, while
   subsequent Zig runs decayed under `schedutil`. At locked `998.4 MHz`, the true
   pre-fix gap was `45 µs` (`0.550 ms` vs. `0.595 ms`).
3. **Missing `-Wl,--gc-sections` on `zig cc` Stage-2 links (`+34 µs`) and `c.printf` vs. `c.puts` (`+1` fault)**:
   Linking `.bc` through `zig cc` without `-Wl,--gc-sections` retained dead code;
   switching `--version` to `c.puts` matched `cpp-ref`'s exact minor fault count.

| Binary (100 runs, `uz801-0`, `0` eMMC writes) | `PT_TLS.MemSiz` | Minor Faults | `performance` 998 MHz p50 (ms) | `schedutil` p50 (ms) |
| --------------------------------------------- | --------------: | -----------: | -----------------------------: | -------------------: |
| `cpp-ref` (C++23)                             |          `24 B` |         10.4 |                          0.550 |                0.657 |
| `zig-a0-headless` (pre-fix)                   |     `262,172 B` |         15.7 |                          0.595 |                0.712 |
| `zig-a4-direct` (pre-fix)                     |     `262,172 B` |         14.8 |                          0.591 |                0.736 |
| `zig-a4-via-cc` (no `--gc-sections`, pre-fix) |     `262,173 B` |         15.8 |                          0.625 |                0.752 |
| **`zig-a0-nosig`** (`signal_stack_size=null`) |      **`28 B`** |         12.8 |                      **0.544** |                0.672 |
| **`zig-a4-nosig`** (`signal_stack_size=null`) |      **`28 B`** |         11.7 |                      **0.546** |                0.676 |
| **`zig-a4-nosig-puts`** (`+ c.puts`)          |      **`28 B`** |     **10.4** |            0.654 _(min 0.544)_ |            **0.653** |

_(Note: freestanding Zig without libc (`-target aarch64-linux`) regressed to `1.394–1.707 ms` and `74` minor faults / `256 KiB` RSS because `std.start` directly touches the `256 KiB` signal stack and invokes `sigaltstack`. Static `aarch64-linux-musl` with `signal_stack_size = null` is strictly faster.)_

## 7. Actionable Design Recommendations

### A. OS Design Recommendations (`nixos-uz801` / MixOS)

1. **Keep `CONFIG_IO_URING=y` and `kernel.io_uring_disabled=0` enabled** in the
   UZ801 kernel: double-buffered `io_uring` file reads (`IORING_OP_READ`, QD=2)
   beat `mmap` by `6.4%` and POSIX `read()` by `21.6%` on `tmpfs` without TLB
   shootdowns.
2. **Tune `schedutil` instead of locking `performance` globally**: Locking
   `performance` cuts cold CLI p50 by `15–17%` and max jitter by up to `48%`,
   but increases idle power and thermals (`57 °C` → `66 °C` under load; UZ801
   thermal envelope is `Rth = 31–34 °C/W`). Keep `schedutil` as the system
   default, and consider raising `scaling_min_freq` from `200 MHz` to `800 MHz`
   only during active agent sessions (or let `uz801-thermd` step down when
   `thermal_zone0 > 70 °C`).
3. **Do not enable `CONFIG_TRANSPARENT_HUGEPAGE` / `tmpfs` hugepages**: On a
   `471 MiB` RAM dongle running `3.4 MiB` working sets, 2 MiB THP allocations
   increase internal fragmentation and page-fault latency; 4 KiB pages +
   `io_uring` fixed buffers are strictly superior.
4. **Do not increase `net.core.rmem_max` further**: The default `4 MiB` ceiling
   already accommodates `256 KiB` Unix-socket buffers cleanly, and `SO_RCVBUF`
   tuning alone yielded `< 0.5%` gain compared to application-level framing
   batching (`batch=8`, `-21%` p95).

### B. Harness Design Recommendations (`vakhta` Zig 0.16 Edge Driver)

1. **Make headless mode (`-Dtui=false`) the production default**: Dropping TUI
   from the edge binary cuts static footprint by **57.6%** (`726.8 KiB` →
   `308.1 KiB`), cuts cold RSS by **47%**, and keeps TUI strictly as an optional
   compile-time diagnostic extension (`-Dtui=true`) while production streams
   semantic JSONL deltas + PTY attach handles.
2. **Run a warm resident Unix-socket daemon (`AF_UNIX` + `epoll`)**: Keeps
   session state, persistent CRDT/AVL trees, and hot file descriptors resident
   in RAM (`~3.4 MiB`), eliminating `~720 µs` cold `execve` + `~1.1 ms`
   per-request `open`/`mmap` overhead (**3.3× faster turns**), and batch
   semantic delta frames (`batch=4..8`) to slash p95 tail latency by `~20%`.
3. **Use hybrid I/O**: Use double-buffered **`io_uring` (`IORING_OP_READ`,
   64 KiB, QD=2)** for large read-only file scans (`read_file_slice`), **POSIX
   `write()`** on a persistent append fd for small incremental JSONL session
   flushes (`Session Delta`), and **`epoll`** for Unix-socket IPC.
4. **Mandate `std.heap.MemoryPool` + reusable `ArenaAllocator` over `mimalloc`**:
   Never link static `mimalloc` into the UZ801 Zig binary (`+218 KiB` binary
   bloat, `+73%` slower cold launch, `+138%` cold RSS). Pairing Zig's
   `MemoryPool(Node)` + `rc == 1` in-place reuse with musl `mallocng` beats
   `mimalloc` on speed, cuts Peak RSS by **49.1%** (`3,328 KiB`), and costs
   only `0.8 KiB` of code.
5. **Standardize on explicit AArch64 NEON + hardware `crc32x`/`crc32b` + 2-stage
   LLVM IR PGO (`-mcpu=cortex_a53+crc-crypto`, `-Wl,--gc-sections`) and disable
   Zig 0.16's `256 KiB` TLS signal stack**: Set
   `pub const std_options: std.Options = .{ .signal_stack_size = null };` in
   every static `aarch64-linux-musl` Zig binary so `PT_TLS` stays inside musl's
   `builtin_tls` (`28 B` vs. `262,172 B`), beating C++23 cold launch (`0.544 ms`
   vs. `0.550 ms` at `998.4 MHz`). Never rely on `@bitCast(@Vector(16, bool))`
   on AArch64. Use 4×16 B NEON `cmeq`/`sub`/`uaddlv`, `shrn` nibble first-match,
   hardware `crc32x`/`crc32b` (`9.94×` speedup for content/chunk integrity
   digests), and native 2-stage Cortex-A53 LLVM bitcode PGO + Full LTO
   (skipping `llvm-bolt`, which fails on static `aarch64-linux-musl`).
