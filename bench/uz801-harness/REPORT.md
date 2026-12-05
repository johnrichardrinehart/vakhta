# UZ801 Cortex-A53 Static-Binary Benchmark: Zig 0.16 vs. C++23 vs. Koka 3.2.2

Measured on live Yiming UZ801 hardware (`root@uz801-0.mycelium.internal`) on
`2026-12-05T23:06:12Z` (`2026-12-05T18:06:12-05:00 EST`, host timezone
`America/New_York`, inferred from `/etc/localtime` on build host).

## 1. Test Hardware and Target Flags

| Property                       | Measured Value on `uz801-0`                                                          |
| ------------------------------ | ------------------------------------------------------------------------------------ |
| SoC / CPU                      | Qualcomm MSM8916, 4× ARM Cortex-A53 r0p0 (`implementer 0x41`, `part 0xd03`, `rev 0`) |
| ISA Features (`/proc/cpuinfo`) | `fp asimd crc32 cpuid` (**no ARMv8 crypto extensions**)                              |
| Kernel                         | `Linux uz801-0 7.3.5 #1-NixOS SMP PREEMPT aarch64`                                   |
| Frequency / Governor           | `800 MHz` idle → `998.4 MHz` max (`schedutil`)                                       |
| Thermal State                  | `57.0 °C` start → `62.0 °C` end (no throttling observed)                             |
| Memory                         | `471 MiB` RAM (`~401 MiB` available), `256 MiB` zswap                                |
| Root Filesystem                | `tmpfs` (`/` mounted `rw,nosuid,nodev,relatime`); all eMMC partitions mounted `ro`   |

### Important Hardware Note (`-crypto` vs `+crypto`)

Although the task brief referenced `-mcpu=cortex-a53+crc+crypto`, live
`/proc/cpuinfo` on `uz801-0` reports `Features : fp asimd crc32 cpuid` with no
`aes`, `pmull`, `sha1`, or `sha2` support. This matches both
`psi/zig-rewrite/flake.nix` (`-Dcpu=cortex_a53+crc-crypto`) and
`psi/cpp-rewrite/flake.nix` (`-mcpu=cortex-a53+crc+nocrypto -mtune=cortex-a53
-mfix-cortex-a53-835769`). All three binaries were compiled for
`aarch64-linux-musl` with `cortex_a53+crc-crypto` to prevent `SIGILL` on
MSM8916 silicon.

### Toolchains and Build Flags

| Language       | Compiler                | Exact Target & Optimization Flags                                                                                                                                                                                                                                   |
| -------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Zig 0.16**   | `zig 0.16.0`            | `zig build-exe -target aarch64-linux-musl -mcpu=cortex_a53+crc-crypto -OReleaseFast -flto -fstrip -lc`                                                                                                                                                              |
| **C++23**      | `zig c++` (Clang 21)    | `-target aarch64-linux-musl -mcpu=cortex_a53+crc-crypto -std=c++23 -O3 -flto=full -fno-exceptions -fno-rtti -mfix-cortex-a53-835769 -static -Wl,-s`                                                                                                                 |
| **Koka 3.2.2** | `koka 3.2.2` → `zig cc` | `koka -O2 --target=c --target-arch=arm64 --cc=koka/aarch64-cc.sh`; wrapper strips host flags and compiles C + `kklib`/`mimalloc` with `-target aarch64-linux-musl -mcpu=cortex_a53+crc-crypto -O3 -flto=full -mfix-cortex-a53-835769 -Wno-date-time -static -Wl,-s` |

## 2. Zero-eMMC I/O Verification

All binaries and fixtures were staged strictly inside `/tmp/uz801-bench` (RAM
`tmpfs`) and deleted before reading the post-run counters.

```text
BEFORE /sys/block/mmcblk0/stat:
     796       32    49987      627        0        0        0        0        0      494      627        0        0        0        0        0        0

AFTER  /sys/block/mmcblk0/stat:
     796       32    49987      627        0        0        0        0        0      494      627        0        0        0        0        0        0
```

Write counter deltas (fields 5–8):

- `writes_completed`: **0**
- `writes_merged`: **0**
- `sectors_written`: **0**
- `time_writing_ms`: **0**

Every field (1–17) had delta `0`.

## 3. Static ELF Verification and Binary Sizes

`readelf -l` confirmed `Elf file type is EXEC (Executable file)` with four
`LOAD` segments and **no `PT_INTERP` segment** on every binary.

| Binary                |             Stripped Size | Ratio vs. C++23 | ELF Verification                                    |
| --------------------- | ------------------------: | --------------: | --------------------------------------------------- |
| `bench-cpp`           | **235.3 KiB** (240,976 B) |           1.00× | `aarch64`, statically linked, stripped, no `INTERP` |
| `bench-zig`           | **264.4 KiB** (270,792 B) |           1.12× | `aarch64`, statically linked, stripped, no `INTERP` |
| `bench-koka`          | **622.1 KiB** (637,016 B) |           2.64× | `aarch64`, statically linked, stripped, no `INTERP` |
| `runner` (W1 harness) |       46.9 KiB (48,000 B) |               — | `aarch64`, statically linked, stripped, no `INTERP` |

_Context from existing `psi` builds_: The existing dynamically linked x86-64
`psi-0.4.0` binary in `/nix/store` (embedding Lua 5.5 + `libghostty-vt`) is
`514.1 KiB` (`526,472 B`), and the `psi-uz801` glibc runtime closure is
`57.6 MiB` (per `psi/zig-rewrite` commit `e86034a`). A static musl binary
eliminates the glibc closure entirely; Koka's baseline static footprint is
`~387 KiB` larger than C++23 because it links `kklib`, `mimalloc`, and
`std/core` runtime modules.

## 4. Head-to-Head Benchmark Results on `uz801-0`

All workloads ran in isolated fresh processes across 3 trials (W1 ran 50
invocations). Tables report the **median of 3 trials** for W2–W4 and exact
quantiles for W1. Peak memory is reported as `/proc/self/status` `VmHWM`
(with `getrusage` `ru_maxrss` in parentheses when different).

### Checksum & Output Parity Proof

Every binary produced **bit-for-bit identical** counts and 64-bit FNV-1a
checksums on every workload:

- **W2** (`sse_10k.txt`, `1,994,357 B`, SHA-256 `aa43e7c7...dbc46c12`):
  `deltas=9045`, `done=50`, `content_bytes=222838`, `tool_bytes=184632`,
  `prompt_tok=1130640`, `comp_tok=48903`, `total_tok=1179543`,
  `checksum=d6429f8d8614bc29` (identical across Zig, C++23, Koka, and
  Koka-`sslice`).
- **W3** (`1,000` frames, `120×40` cells):
  `emitted_bytes=17584519`, `dirty_cells=841342`, `checksum=a76019a905b1cb68`
  (identical across Zig, C++23, and Koka).
- **W4** (`10,000` persistent AVL transitions, `157` pinned snapshots):
  `final_nodes=3165`, `history_nodes=5588`, `root_checksum=d2c44caf0721c9d3`,
  `history_checksum=537b97c25d1030c1`, `verify_acc=8d52b4f10f28ebfc`,
  `query_acc=16b3cf0f6f9ced4c` (identical across Zig, C++23, and Koka; Zig and
  C++23 also assert `live_nodes == 0` after teardown).

### Summary Table

| Workload               | Metric                   |                Zig 0.16 |                       C++23 |                         Koka 3.2.2 |                             Koka vs. Fastest |
| ---------------------- | ------------------------ | ----------------------: | --------------------------: | ---------------------------------: | -------------------------------------------: |
| **Binary Size**        | Stripped static KiB      |                   264.4 |                   **235.3** |                              622.1 |                                 2.64× larger |
| **W1 Cold Startup**    | min / **p50** / p95 (ms) |   0.558 / 0.679 / 0.753 |   **0.525 / 0.658 / 0.752** |              1.406 / 1.552 / 2.723 |                       **2.36× slower** (p50) |
| **W1 Peak RSS**        | `ru_maxrss` (KiB)        |                 **160** |                         168 |                                344 |                                 2.15× higher |
| **W2 SSE/JSON (10×)**  | Total time (ms)          |               **406.0** |                       420.8 | 1,171.5 _(15,133.5 pure `sslice`)_ |     **2.89× slower** _(37.3× pure `sslice`)_ |
| **W2 Throughput**      | MiB/s                    |               **46.84** |                       45.20 |       16.24 _(1.26 pure `sslice`)_ |                                        0.35× |
| **W2 Peak RSS**        | `VmHWM` (KiB)            |                   2,164 |                   **2,156** |    22,756 _(44,712 pure `sslice`)_ |    **10.55× higher** _(20.7× pure `sslice`)_ |
| **W3 TUI 120×40 (1k)** | Total time (ms)          |               **244.5** |                       390.4 |                              509.5 |                             **2.08× slower** |
| **W3 Frame Rate**      | ms/frame (FPS)           |      **0.2445 (4,090)** |              0.3904 (2,562) |                     0.5095 (1,963) |                                        0.48× |
| **W3 Peak RSS**        | `VmHWM` (KiB)            | 364 _(900 `ru_maxrss`)_ | **360** _(900 `ru_maxrss`)_ |        2,812 _(2,776 `ru_maxrss`)_ |                             **7.81× higher** |
| **W4 Persistent AVL**  | Total time (ms)          |                   62.92 |                   **58.55** |               60.13 _(best 59.90)_ | **1.03× vs. C++23; 0.96× (faster!) vs. Zig** |
| **W4 Throughput**      | transitions/sec          |                 158,943 |                 **170,793** |                            166,315 |                              0.97× vs. C++23 |
| **W4 Peak RSS**        | `VmHWM` (KiB)            |                   6,472 |                       6,468 |    **3,820** _(3,672 `ru_maxrss`)_ |                    **0.59× (41% less RAM!)** |

### Per-Trial Raw Measurements (`uz801-0`)

| Trial | Temp / Freq     | W2 Zig / C++ / Koka (ms) | W3 Zig / C++ / Koka (ms) | W4 Zig / C++ / Koka (ms) |
| ----: | --------------- | -----------------------: | -----------------------: | -----------------------: |
|     1 | 58 °C / 800 MHz |  405.4 / 420.6 / 1,169.9 |    244.0 / 390.8 / 516.0 |       62.9 / 58.6 / 59.9 |
|     2 | 62 °C / 800 MHz |  409.9 / 420.8 / 1,171.5 |    244.5 / 388.9 / 509.5 |       63.2 / 58.9 / 60.1 |
|     3 | 62 °C / 800 MHz |  406.0 / 420.8 / 1,172.3 |    245.9 / 390.4 / 508.3 |     62.7 / 57.2 / 90.7\* |

_\*Trial 3 Koka W4 experienced a single 30 ms scheduling/frequency stall; Trials 1–2 repeated within 0.4% (`59.90 ms` and `60.13 ms`)._

## 5. Technical Analysis: Where Each Language Wins and Loses

### Where Zig 0.16 and C++23 Win

1. **Cold startup & binary size (W1)**: Zig (`0.68 ms` p50, `160 KiB` RSS) and
   C++23 (`0.66 ms` p50, `168 KiB` RSS) execute directly from `_start` → musl
   `main` with no runtime initialization. Koka initializes `kklib`, `mimalloc`
   arenas, and 26 stdlib modules (`1.55 ms` p50, `2.72 ms` p95, `344 KiB` RSS).
2. **Byte-oriented parsing and streaming buffers (W2, W3)**:
   - On W2, Zig (`46.8 MiB/s`) and C++23 (`45.2 MiB/s`) scan raw byte slices in
     registers with `2.16 MiB` Peak RSS (virtually just the `1.90 MiB` file
     buffer). Koka lacks a public byte-slice module in its standard library;
     idiomatic `std/core/sslice` UTF-8 scanning runs at `1.26 MiB/s` (**37×
     slower**) and peaks at `44.7 MiB` RSS. Even after writing a 2-line C FFI
     byte accessor (`bench_str_byte_at`) and rewriting every loop to single-site
     tail recursion, Koka peaks at `16.2 MiB/s` (**2.9× slower**) and `22.8 MiB`
     RSS (**10.5× more RAM**) due to boxed `w2-stats` / tuple returns and
     `mimalloc` segment retention.
   - On W3, Zig (`0.244 ms/frame`, `4,090 FPS`) leads C++23 (`0.390 ms/frame`,
     `2,562 FPS`) because Zig writes ANSI bytes into a pre-sized raw slice
     (`ByteBuf`) without per-byte `std::vector::push_back` capacity checks.
     Koka requires a 2-line unboxed `vector<int32>` FFI (`vec32-get`/`vec32-set`)
     plus tail recursion to reach `0.510 ms/frame` (`1,963 FPS`, 2.08× slower
     than Zig) and `2,812 KiB` RSS (7.8× higher, because `vector<int32>` stores
     8-byte `kk_box_t` slots, inflating the 256 KiB output buffer to 2 MiB).
     Without that FFI, idiomatic Koka `while` loops with `var` refs and
     `out[i] := b` (`kk_ref_vector_assign_borrow`) were **>50× slower** in
     x86-64 host testing because Koka allocates heap `kk_ref_t` cells for
     loop-captured `var`s.

### Where Koka 3.2.2 Wins

- **Persistent structural state with shared history (W4)**:
  Koka's 100% pure immutable `type avl` — with **zero manual reference counting
  and zero unsafe code** — achieved `60.1 ms` median (`166.3k ops/s`),
  **beating Zig 0.16 (`62.9 ms`) by 4.6%** and landing **within 2.7% of C++23
  (`58.6 ms`)**, while using **41% less Peak RSS (`3,820 KiB` vs. `6,468–6,472
KiB`)**!
- Even though Koka's generated `bench.c` (`26,254` lines) emitted `25`
  `kk_datatype_ptr_reuse` sites (reusing nodes in-place on key updates and
  reusing state structs) while still allocating fresh nodes inside
  non-inlined `avl-balance-node`, Perceus's prompt deterministic drops paired
  with `mimalloc`'s compact size-class slabs dramatically outperformed musl
  `mallocng`'s slab fragmentation under high node churn.

## 6. Documented Koka 3.2.2 Static Cross-Compilation & Compiler Friction

Rewriting a production systems CLI/TUI for UZ801 in Koka 3.2.2 faces four
concrete toolchain hazards observed directly during this benchmark:

1. **Broken `--target-arch=arm64` C-flag synthesis**: Even when passed
   `--target=c --target-arch=arm64`, Koka 3.2.2 unconditionally injects host
   x86-64 compiler flags (`-march=haswell -mtune=native -O2 -g`) when invoking
   `--cc`. Cross-compiling requires a wrapper script (`koka/aarch64-cc.sh`) to
   strip host `-march`/`-mtune`/`-g`/`-O*` and inject `-target aarch64-linux-musl
-mcpu=cortex_a53+crc-crypto -O3 -flto=full -static`.
2. **Vendored `mimalloc` reproducibility error under `zig cc`**:
   `kklib/mimalloc/src/options.c:215` expands `__DATE__` and `__TIME__`,
   failing under `zig cc`'s default `-Werror=date-time` unless `-Wno-date-time`
   is injected.
3. **Compiler exponential blowup / hang in Core unroller & FIP checker**:
   - Tail-recursive functions with multiple (`>= 3`) recursive self-call sites
     inside nested branches caused Koka 3.2.2 (`-O1` and `-O2`) to hang
     indefinitely inside `check` (confirmed over >1 hour before `SIGKILL`).
     Refactoring loops to a single tail-call site at the bottom of the function
     cut `bench.c` from `81,362` lines to `26,254` lines and reduced compile
     time to seconds.
   - Marking multi-branch `avl-balance-node` as `inline fip` caused a similar
     type/FIP-checker blowup.
   - Koka also creates `-o` binaries with mode `0644` (non-executable) when
     using a custom `--cc`, requiring an explicit `chmod +x`.
4. **No stdlib byte-buffer or zero-copy slice API**: High-throughput byte
   parsing and ANSI frame rendering cannot be written competitively in pure
   Koka stdlib without dropping to C FFI (`bench_str_byte_at`, `vec32-get`,
   `vec32-set`). Writing idiomatic imperative `while` loops with `var`
   variables silently heap-allocates `kk_ref_t` boxes per variable, causing
   25×–56× regressions unless rewritten into single-tail-call recursion.

## 7. Feasibility Verdict: Should `psi` Be Rewritten in Koka for UZ801?

**Verdict: NO for a full rewrite; YES only as a targeted state/CRDT library
idea (not a full host replacement).**

A full Koka 3.2.2 rewrite of `psi` **cannot beat Zig 0.16 or C++23** on
Cortex-A53 latency, throughput, memory footprint, or binary size across the
full coding-agent workload:

- **Where `psi` spends its real time and RAM on UZ801** — fast CLI launch (W1),
  high-throughput HTTP/SSE/JSON token streaming (W2), ANSI/Unicode TUI grid
  rendering + `libghostty-vt` FFI (W3), and tight RAM budgets on a 471 MiB
  dongle — **Zig 0.16 and C++23 dominate by 2.1×–2.9× in speed (up to 37× vs.
  pure Koka stdlib) and 2×–10.5× in Peak RSS**, with 2.4×–2.6× smaller static
  binaries and zero compiler-hang risk.
- **Where Koka genuinely shines** — persistent versioned turn-tree / CRDT state
  transitions (W4) — Koka's Perceus + `mimalloc` runtime **matched C++23, beat
  Zig by 4.6%, and cut Peak RSS by 41%** without manual reference counting.
  However, a Zig or C++23 host can capture that exact W4 advantage in ~120 lines
  by pairing its existing intrusive-RC CoW tree with a dedicated slab/pool
  allocator (e.g., `std.heap.MemoryPool` in Zig or a fixed-size arena/freelist
  in C++23), avoiding Koka's 2.6× binary bloat, 10× parser RAM overhead,
  missing byte-slice stdlib, and immature cross-compilation pipeline.

### Final Recommendation

- **Primary host language for `vakhta` / `psi` on UZ801**: **Zig 0.16** or
  **C++23** (Zig won W2 and W3 on UZ801 with a simpler single-toolchain static
  musl build; C++23 edged out W1, W4, and stripped binary size by ~11%).
- **Adopt from the Koka experiment**: Use a slab/pool allocator for persistent
  turn-tree/CRDT nodes in Zig/C++23 to match Koka's `3.8 MiB` W4 footprint, and
  keep Zig's pre-sized raw output slice pattern for ANSI rendering (`4,090 FPS`
  on Cortex-A53).
