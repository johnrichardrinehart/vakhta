const std = @import("std");
const build_options = @import("build_options");
const wl = @import("workloads.zig");
const daemon_uring = if (STEP == .a4) @import("daemon_uring.zig") else struct {};
const c = wl.c;

// Disable Zig 0.16's default 256 KiB threadlocal signal_stack in PT_TLS (.tbss).
// Without this, static musl __init_tls overflows builtin_tls and executes an extra
// 264 KiB mmap() + 4-5 minor page faults on every process start (~45 us on UZ801).
pub const std_options: std.Options = .{
    .signal_stack_size = null,
};

const tui_diag = if (build_options.enable_tui) @import("tui_diag.zig") else struct {};

const STEP: wl.Step = blk: {
    if (std.mem.eql(u8, build_options.step, "a0")) break :blk .a0;
    if (std.mem.eql(u8, build_options.step, "a1")) break :blk .a1;
    if (std.mem.eql(u8, build_options.step, "a2")) break :blk .a2;
    if (std.mem.eql(u8, build_options.step, "a3")) break :blk .a3;
    if (std.mem.eql(u8, build_options.step, "a4")) break :blk .a4;
    @compileError("invalid build_options.step");
};

const USE_SLAB: bool = build_options.use_slab;
const USE_MIMALLOC: bool = build_options.use_mimalloc;
const USE_SMP: bool = build_options.use_smp;

// Static mimalloc 3.3.2 C ABI hooks (only linked when -Dallocator=mimalloc)
extern fn mi_malloc(size: usize) ?*anyopaque;
extern fn mi_malloc_aligned(size: usize, alignment: usize) ?*anyopaque;
extern fn mi_realloc_aligned(p: ?*anyopaque, newsize: usize, alignment: usize) ?*anyopaque;
extern fn mi_free(p: ?*anyopaque) void;

const MiAllocator = struct {
    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, _: usize) ?[*]u8 {
        const align_bytes = alignment.toByteUnits();
        const ptr = if (align_bytes <= @alignOf(usize))
            mi_malloc(len)
        else
            mi_malloc_aligned(len, align_bytes);
        return @ptrCast(ptr);
    }

    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }

    fn remap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, _: usize) ?[*]u8 {
        const ptr = mi_realloc_aligned(memory.ptr, new_len, alignment.toByteUnits());
        return @ptrCast(ptr);
    }

    fn free(_: *anyopaque, memory: []u8, _: std.mem.Alignment, _: usize) void {
        mi_free(memory.ptr);
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn allocator() std.mem.Allocator {
        return .{ .ptr = undefined, .vtable = &vtable };
    }
};

fn getAllocator() std.mem.Allocator {
    if (comptime USE_MIMALLOC) return MiAllocator.allocator();
    if (comptime USE_SMP) return std.heap.smp_allocator;
    return std.heap.c_allocator;
}

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    var mode: []const u8 = "suite";
    var lines_path: [*:0]const u8 = "/tmp/zig-hillclimb/lines_20k.txt";
    var sse_path: [*:0]const u8 = "/tmp/zig-hillclimb/sse_10k.txt";
    var session_path: [*:0]const u8 = "/tmp/zig-hillclimb/session_zig.jsonl";
    var sock_path: [*:0]const u8 = "/tmp/zig-hillclimb/vakhta.sock";
    var slice_mode: wl.SliceMode = .auto;
    var reqs: usize = 200;
    var rcvbuf: c_int = 0;
    var batch_sz: usize = 1;

    var i: usize = 1;
    const argc_u: usize = @intCast(argc);
    while (i < argc_u) : (i += 1) {
        const arg = std.mem.span(argv[i]);
        if (std.mem.eql(u8, arg, "--version")) {
            _ = c.puts(
                "vakhta-zig " ++ build_options.step ++
                    " tui=" ++ (if (comptime build_options.enable_tui) "true" else "false") ++
                    " slab=" ++ (if (comptime USE_SLAB) "true" else "false") ++
                    " alloc=" ++ (if (comptime USE_MIMALLOC) "mimalloc" else if (comptime USE_SMP) "smp" else "musl"),
            );
            return 0;
        } else if (std.mem.eql(u8, arg, "--bench") and i + 1 < argc_u) {
            i += 1;
            mode = std.mem.span(argv[i]);
        } else if (std.mem.eql(u8, arg, "--lines") and i + 1 < argc_u) {
            i += 1;
            lines_path = argv[i];
        } else if (std.mem.eql(u8, arg, "--sse") and i + 1 < argc_u) {
            i += 1;
            sse_path = argv[i];
        } else if (std.mem.eql(u8, arg, "--session") and i + 1 < argc_u) {
            i += 1;
            session_path = argv[i];
        } else if (std.mem.eql(u8, arg, "--sock") and i + 1 < argc_u) {
            i += 1;
            sock_path = argv[i];
        } else if (std.mem.eql(u8, arg, "--slice-mode") and i + 1 < argc_u) {
            i += 1;
            const sm = std.mem.span(argv[i]);
            if (std.mem.eql(u8, sm, "read64k")) slice_mode = .read64k else if (std.mem.eql(u8, sm, "mmap_demand")) slice_mode = .mmap_demand else if (std.mem.eql(u8, sm, "mmap_populate")) slice_mode = .mmap_populate;
        } else if (std.mem.eql(u8, arg, "--reqs") and i + 1 < argc_u) {
            i += 1;
            reqs = @intCast(c.atoi(argv[i]));
        } else if (std.mem.eql(u8, arg, "--rcvbuf") and i + 1 < argc_u) {
            i += 1;
            rcvbuf = c.atoi(argv[i]);
        } else if (std.mem.eql(u8, arg, "--batch") and i + 1 < argc_u) {
            i += 1;
            batch_sz = @intCast(c.atoi(argv[i]));
        }
    }

    const alloc = getAllocator();
    const label = build_options.label;

    if (std.mem.eql(u8, mode, "slice")) {
        const r = wl.runSlice(STEP, alloc, lines_path, slice_mode);
        _ = c.printf(
            "SLICE bin=%s ms=%.3f lines_sum=%llu bytes=%llu checksum=%016llx crc32=%08x vmhwm_kib=%ld\n",
            label.ptr,
            r.elapsed_ms,
            @as(c_ulonglong, r.total_lines_sum),
            @as(c_ulonglong, r.bytes_out),
            @as(c_ulonglong, r.checksum),
            r.crc32,
            wl.readVmHwmKib(),
        );
        return 0;
    }
    if (std.mem.eql(u8, mode, "json")) {
        const r = wl.runJsonRt(STEP, alloc);
        _ = c.printf(
            "JSON bin=%s ms=%.3f bytes=%llu checksum=%016llx vmhwm_kib=%ld\n",
            label.ptr,
            r.elapsed_ms,
            @as(c_ulonglong, r.encoded_bytes),
            @as(c_ulonglong, r.checksum),
            wl.readVmHwmKib(),
        );
        return 0;
    }
    if (std.mem.eql(u8, mode, "session")) {
        const r = wl.runSessionDelta(STEP, alloc, session_path);
        _ = c.printf(
            "SESSION bin=%s ms=%.3f bytes=%llu keep1500=%llu keep4000=%llu checksum=%016llx vmhwm_kib=%ld\n",
            label.ptr,
            r.elapsed_ms,
            @as(c_ulonglong, r.file_bytes),
            @as(c_ulonglong, r.keep_1500),
            @as(c_ulonglong, r.keep_4000),
            @as(c_ulonglong, r.checksum),
            wl.readVmHwmKib(),
        );
        return 0;
    }
    if (std.mem.eql(u8, mode, "sse")) {
        const r = wl.runSse(STEP, alloc, sse_path);
        _ = c.printf(
            "SSE bin=%s ms=%.3f deltas=%llu done=%llu content=%llu tool=%llu tokens=%llu checksum=%016llx vmhwm_kib=%ld\n",
            label.ptr,
            r.elapsed_ms,
            @as(c_ulonglong, r.delta_count),
            @as(c_ulonglong, r.done_count),
            @as(c_ulonglong, r.content_bytes),
            @as(c_ulonglong, r.tool_bytes),
            @as(c_ulonglong, r.total_tokens),
            @as(c_ulonglong, r.checksum),
            wl.readVmHwmKib(),
        );
        return 0;
    }
    if (std.mem.eql(u8, mode, "avl")) {
        const r = wl.runAvl(USE_SLAB, alloc);
        _ = c.printf(
            "AVL bin=%s ms=%.3f nodes=%llu hnodes=%llu checksum=%016llx vmhwm_kib=%ld rumaxrss_kib=%ld\n",
            label.ptr,
            r.elapsed_ms,
            @as(c_ulonglong, r.final_nodes),
            @as(c_ulonglong, r.history_nodes),
            @as(c_ulonglong, r.checksum),
            wl.readVmHwmKib(),
            wl.readRuMaxRssKib(),
        );
        return 0;
    }
    if (std.mem.eql(u8, mode, "crc32")) {
        const r = wl.runCrcAudit(STEP.hasNeon(), alloc, lines_path);
        const mib_s = (@as(f64, @floatFromInt(r.bytes)) / (1024.0 * 1024.0)) / (r.elapsed_ms / 1000.0);
        _ = c.printf(
            "CRC32 bin=%s hw=%s ms=%.3f mib_s=%.1f bytes=%llu crc=%08x\n",
            label.ptr,
            if (comptime STEP.hasNeon()) "true" else "false",
            r.elapsed_ms,
            mib_s,
            @as(c_ulonglong, r.bytes),
            r.crc,
        );
        return 0;
    }
    if (std.mem.eql(u8, mode, "tui-diag")) {
        if (comptime build_options.enable_tui) {
            const t0 = wl.nowNs();
            const b = tui_diag.runTuiDiag(200);
            const t1 = wl.nowNs();
            _ = c.printf("TUI_DIAG bin=%s ms=%.3f bytes=%llu\n", label.ptr, @as(f64, @floatFromInt(t1 - t0)) / 1e6, @as(c_ulonglong, b));
            return 0;
        } else {
            _ = c.fprintf(c.stderr, "tui-diag disabled in production headless build (-Dtui=false)\n");
            return 2;
        }
    }
    if (std.mem.eql(u8, mode, "uring")) {
        if (comptime STEP == .a4) {
            daemon_uring.runIoUringBench(alloc, lines_path, session_path);
            return 0;
        }
        _ = c.fprintf(c.stderr, "uring mode requires step a4\n");
        return 2;
    }
    if (std.mem.eql(u8, mode, "daemon-epoll")) {
        if (comptime STEP == .a4) {
            daemon_uring.runWarmDaemonBench(alloc, sock_path, lines_path, false, reqs, rcvbuf, batch_sz);
            return 0;
        }
        _ = c.fprintf(c.stderr, "daemon-epoll mode requires step a4\n");
        return 2;
    }
    if (std.mem.eql(u8, mode, "daemon-uring")) {
        if (comptime STEP == .a4) {
            daemon_uring.runWarmDaemonBench(alloc, sock_path, lines_path, true, reqs, rcvbuf, batch_sz);
            return 0;
        }
        _ = c.fprintf(c.stderr, "daemon-uring mode requires step a4\n");
        return 2;
    }
    if (std.mem.eql(u8, mode, "suite")) {
        const s0 = wl.nowNs();
        const r1 = if (comptime STEP == .a4)
            daemon_uring.runSliceIoUring(alloc, lines_path)
        else
            wl.runSlice(STEP, alloc, lines_path, slice_mode);
        const r2 = wl.runJsonRt(STEP, alloc);
        const r3 = wl.runSessionDelta(STEP, alloc, session_path);
        const r4 = wl.runSse(STEP, alloc, sse_path);
        const r5 = wl.runAvl(USE_SLAB, alloc);
        const s1 = wl.nowNs();
        const all_chk = wl.fnvU64(wl.fnvU64(wl.fnvU64(wl.fnvU64(wl.fnvU64(wl.FNV_OFFSET, r1.checksum), r2.checksum), r3.checksum), r4.checksum), r5.checksum);
        _ = c.printf(
            "SUITE bin=%s wall_ms=%.3f slice_ms=%.3f json_ms=%.3f session_ms=%.3f sse_ms=%.3f avl_ms=%.3f " ++
                "chk_slice=%016llx chk_json=%016llx chk_session=%016llx chk_sse=%016llx chk_avl=%016llx chk_all=%016llx " ++
                "vmhwm_kib=%ld rumaxrss_kib=%ld\n",
            label.ptr,
            @as(f64, @floatFromInt(s1 - s0)) / 1e6,
            r1.elapsed_ms,
            r2.elapsed_ms,
            r3.elapsed_ms,
            r4.elapsed_ms,
            r5.elapsed_ms,
            @as(c_ulonglong, r1.checksum),
            @as(c_ulonglong, r2.checksum),
            @as(c_ulonglong, r3.checksum),
            @as(c_ulonglong, r4.checksum),
            @as(c_ulonglong, r5.checksum),
            @as(c_ulonglong, all_chk),
            wl.readVmHwmKib(),
            wl.readRuMaxRssKib(),
        );
        return 0;
    }

    _ = c.fprintf(c.stderr, "unknown mode\n");
    return 2;
}
