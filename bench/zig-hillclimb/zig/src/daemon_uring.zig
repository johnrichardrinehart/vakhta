/// Step A4: Warm resident Unix-socket daemon + io_uring vs POSIX I/O & epoll
/// benchmarks for live Linux 7.3.5 on Yiming UZ801 (ARM Cortex-A53).
const std = @import("std");
const linux = std.os.linux;
const simd = @import("simd.zig");
const wl = @import("workloads.zig");
const c = wl.c;

const c_net = @cImport({
    @cInclude("sys/socket.h");
    @cInclude("sys/un.h");
    @cInclude("sys/epoll.h");
    @cInclude("errno.h");
});

// ============================================================================
// 1. io_uring vs POSIX pread / mmap on read_file_slice (20k-line file)
// ============================================================================

fn readFileSliceIoUring(
    alloc: std.mem.Allocator,
    ring: *linux.IoUring,
    path: [*:0]const u8,
    offset: i64,
    limit: i64,
    max_bytes: usize,
    out: *std.ArrayList(u8),
) wl.SliceScanOut {
    const fd = c.open(path, c.O_RDONLY);
    if (fd < 0) @panic("open lines failed");
    defer _ = c.close(fd);

    const sz = wl.fileSizeFd(fd);

    out.clearRetainingCapacity();
    if (sz == 0) return .{ .total_lines = 0, .truncated = false };

    // Double-buffered pipelined 64 KiB io_uring reads (QD=2) so next chunk is queued
    // while NEON scans the current chunk.
    const CHUNK: usize = 65536;
    var bufs: [2][CHUNK]u8 = undefined;
    var file_off: usize = 0;
    var inflight: usize = 0;

    // Issue initial read(s)
    var slot: usize = 0;
    while (slot < 2 and file_off < sz) : (slot += 1) {
        const want = @min(CHUNK, sz - file_off);
        _ = ring.read(slot, fd, .{ .buffer = bufs[slot][0..want] }, file_off) catch @panic("uring read prep");
        file_off += want;
        inflight += 1;
    }
    _ = ring.submit() catch @panic("uring submit");

    var line: i64 = 0;
    var total_lines: i64 = 0;
    var saw_any = false;
    var last_was_nl = false;
    var truncated = false;

    // Reorder completions by expected slot order (for small 2-slot pipeline,
    // wait for each chunk in sequential order).
    var next_slot: usize = 0;
    var pending_res: [2]?usize = .{ null, null };

    while (inflight > 0) {
        while (pending_res[next_slot] == null) {
            const cqe = ring.copy_cqe() catch @panic("uring copy_cqe");
            if (cqe.res < 0) @panic("uring read error");
            const s: usize = @intCast(cqe.user_data);
            pending_res[s] = @intCast(cqe.res);
        }
        const read_count = pending_res[next_slot].?;
        pending_res[next_slot] = null;
        inflight -= 1;

        const cur_buf = bufs[next_slot][0..read_count];
        if (read_count > 0) {
            saw_any = true;
            last_was_nl = cur_buf[read_count - 1] == '\n';

            if (truncated or (line >= offset and (line - offset) >= limit)) {
                const nls: i64 = @intCast(simd.countNewlinesNeon(cur_buf));
                total_lines += nls;
                line += nls;
            } else {
                var skip_whole = false;
                if (line < offset) {
                    const nls: i64 = @intCast(simd.countNewlinesNeon(cur_buf));
                    if (line + nls < offset) {
                        total_lines += nls;
                        line += nls;
                        skip_whole = true;
                    }
                }
                if (!skip_whole) {
                    var pos: usize = 0;
                    while (pos < read_count) {
                        if (truncated or (line >= offset and (line - offset) >= limit)) {
                            const nls: i64 = @intCast(simd.countNewlinesNeon(cur_buf[pos..read_count]));
                            total_lines += nls;
                            line += nls;
                            break;
                        }
                        const slice = cur_buf[pos..read_count];
                        const rel = simd.findByteNeon(slice, '\n');
                        const has_nl = rel < slice.len;
                        const span = if (has_nl) rel + 1 else slice.len;
                        if (line >= offset and (line - offset) < limit and !truncated) {
                            var want = span;
                            if (out.items.len >= max_bytes) {
                                truncated = true;
                                want = 0;
                            } else if (want > max_bytes - out.items.len) {
                                truncated = true;
                                want = max_bytes - out.items.len;
                            }
                            if (want > 0) out.appendSlice(alloc, slice[0..want]) catch @panic("oom");
                        }
                        pos += span;
                        if (has_nl) {
                            total_lines += 1;
                            line += 1;
                        }
                    }
                }
            }
        }

        // Refill completed slot immediately if more bytes remain
        if (file_off < sz) {
            const want = @min(CHUNK, sz - file_off);
            _ = ring.read(next_slot, fd, .{ .buffer = bufs[next_slot][0..want] }, file_off) catch @panic("uring read prep");
            _ = ring.submit() catch @panic("uring submit");
            file_off += want;
            inflight += 1;
        }
        next_slot ^= 1;
    }

    if (saw_any and !last_was_nl) total_lines += 1;
    while (out.items.len > 0 and out.items[out.items.len - 1] == '\n') {
        out.items.len -= 1;
    }
    return .{ .total_lines = total_lines, .truncated = truncated };
}

pub fn runSliceIoUring(alloc: std.mem.Allocator, lines_path: [*:0]const u8) wl.SliceResult {
    var ring = linux.IoUring.init(16, 0) catch @panic("IoUring.init failed");
    defer ring.deinit();

    var res = wl.SliceResult{};
    const offsets = [_]i64{ 0, 8000, 15000, 19500 };
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    out.ensureTotalCapacity(alloc, 20480) catch @panic("oom");

    const t0 = wl.nowNs();
    for (0..25) |_| {
        for (offsets) |off| {
            const r = readFileSliceIoUring(alloc, &ring, lines_path, off, 200, 65536, &out);
            res.total_lines_sum += @intCast(r.total_lines);
            res.bytes_out += out.items.len;
            res.checksum = wl.fnvU64(res.checksum, @intCast(r.total_lines));
            res.checksum = wl.fnvU64(res.checksum, if (r.truncated) 1 else 0);
            res.checksum = wl.fnvBytes(res.checksum, out.items);
        }
    }
    const t1 = wl.nowNs();
    res.elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    return res;
}

// ============================================================================
// 2. io_uring vs POSIX write on Session Delta (25 incremental JSONL writes)
// ============================================================================

fn runSessionDeltaIoUring(base_alloc: std.mem.Allocator, session_path: [*:0]const u8) wl.SessionResult {
    var ring = linux.IoUring.init(16, 0) catch @panic("IoUring.init failed");
    defer ring.deinit();

    var res = wl.SessionResult{};
    const roles_tbl = [_][]const u8{ "user", "assistant", "tool-call", "tool-result" };
    _ = c.unlink(session_path);

    const t0 = wl.nowNs();
    var msg_arena = std.heap.ArenaAllocator.init(base_alloc);
    defer msg_arena.deinit();
    const str_alloc = msg_arena.allocator();

    var roles: [400][]const u8 = undefined;
    var texts: [400][]u8 = undefined;
    var prefix: [401]usize = undefined;
    prefix[0] = 0;
    var msg_count: usize = 0;
    var saved_idx: usize = 0;

    var chunk_scratch: std.ArrayList(u8) = .empty;
    defer chunk_scratch.deinit(base_alloc);
    chunk_scratch.ensureTotalCapacity(base_alloc, 4096) catch @panic("oom");

    const persist_fd = c.open(session_path, c.O_CREAT | c.O_WRONLY | c.O_TRUNC, @as(c_uint, 0o644));
    if (persist_fd < 0) @panic("open session failed");

    var file_off: u64 = 0;
    for (0..25) |save| {
        for (0..16) |j| {
            const idx = save * 16 + j;
            const role = roles_tbl[idx & 3];
            roles[msg_count] = role;
            var tbuf: [256]u8 = undefined;
            var p: usize = 0;
            var nbuf: [24]u8 = undefined;
            @memcpy(tbuf[p .. p + 5], "turn ");
            p += 5;
            tbuf[p] = @intCast('0' + (idx / 100) % 10);
            tbuf[p + 1] = @intCast('0' + (idx / 10) % 10);
            tbuf[p + 2] = @intCast('0' + (idx % 10));
            p += 3;
            @memcpy(tbuf[p .. p + 6], " role=");
            p += 6;
            @memcpy(tbuf[p .. p + role.len], role);
            p += role.len;
            const mid = " delta payload \"escaped\"\nline2 seq=";
            @memcpy(tbuf[p .. p + mid.len], mid);
            p += mid.len;
            const s1 = simd.formatI64Fast(&nbuf, @intCast(idx * 17));
            @memcpy(tbuf[p .. p + s1.len], s1);
            p += s1.len;
            const mid2 = " tok_probe=";
            @memcpy(tbuf[p .. p + mid2.len], mid2);
            p += mid2.len;
            const s2 = simd.formatI64Fast(&nbuf, @intCast((idx * 31) % 997));
            @memcpy(tbuf[p .. p + s2.len], s2);
            p += s2.len;

            texts[msg_count] = str_alloc.dupe(u8, tbuf[0..p]) catch @panic("oom");
            const pi = (texts[msg_count].len + 3) / 4;
            const est = (221 * pi + 199) / 200;
            prefix[msg_count + 1] = prefix[msg_count] + est;
            msg_count += 1;
        }

        chunk_scratch.clearRetainingCapacity();
        while (saved_idx < msg_count) : (saved_idx += 1) {
            chunk_scratch.appendSlice(base_alloc, "{\"seq\":") catch @panic("oom");
            wl.appendI64(true, base_alloc, &chunk_scratch, @intCast(saved_idx));
            chunk_scratch.appendSlice(base_alloc, ",\"role\":") catch @panic("oom");
            wl.appendJsonEscaped(true, base_alloc, &chunk_scratch, roles[saved_idx]);
            chunk_scratch.appendSlice(base_alloc, ",\"tokens\":") catch @panic("oom");
            wl.appendI64(true, base_alloc, &chunk_scratch, @intCast(prefix[saved_idx + 1] - prefix[saved_idx]));
            chunk_scratch.appendSlice(base_alloc, ",\"text\":") catch @panic("oom");
            wl.appendJsonEscaped(true, base_alloc, &chunk_scratch, texts[saved_idx]);
            chunk_scratch.appendSlice(base_alloc, "}\n") catch @panic("oom");
        }

        var written: usize = 0;
        while (written < chunk_scratch.items.len) {
            _ = ring.write(1, persist_fd, chunk_scratch.items[written..], file_off) catch @panic("uring write prep");
            _ = ring.submit_and_wait(1) catch @panic("uring submit_and_wait");
            const cqe = ring.copy_cqe() catch @panic("uring copy_cqe");
            if (cqe.res <= 0) @panic("uring write failed");
            const w: usize = @intCast(cqe.res);
            written += w;
            file_off += w;
        }
    }
    _ = c.close(persist_fd);

    const rfd = c.open(session_path, c.O_RDONLY);
    if (rfd < 0) @panic("open session read failed");
    defer _ = c.close(rfd);
    var rbuf: [65536]u8 = undefined;
    var roff: u64 = 0;
    var lines: u64 = 0;
    while (true) {
        _ = ring.read(2, rfd, .{ .buffer = &rbuf }, roff) catch @panic("uring read prep");
        _ = ring.submit_and_wait(1) catch @panic("uring submit_and_wait");
        const cqe = ring.copy_cqe() catch @panic("uring copy_cqe");
        if (cqe.res <= 0) break;
        const n: usize = @intCast(cqe.res);
        roff += n;
        res.file_bytes += n;
        lines += simd.countNewlinesNeon(rbuf[0..n]);
        res.checksum = wl.fnvBytes(res.checksum, rbuf[0..n]);
    }

    const total = prefix[400];
    var lo: usize = 0;
    var hi: usize = 400;
    const thr1 = if (1500 >= total) 0 else total - 1500;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (prefix[mid] < thr1) lo = mid + 1 else hi = mid;
    }
    res.keep_1500 = if (1500 >= total) 400 else 400 - @min(lo + 1, 400) + 1;

    lo = 0;
    hi = 400;
    const thr2 = if (4000 >= total) 0 else total - 4000;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (prefix[mid] < thr2) lo = mid + 1 else hi = mid;
    }
    res.keep_4000 = if (4000 >= total) 400 else 400 - @min(lo + 1, 400) + 1;

    res.checksum = wl.fnvU64(res.checksum, lines);
    res.checksum = wl.fnvU64(res.checksum, res.keep_1500);
    res.checksum = wl.fnvU64(res.checksum, res.keep_4000);
    const t1 = wl.nowNs();
    _ = c.unlink(session_path);
    res.elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    return res;
}

pub fn runIoUringBench(alloc: std.mem.Allocator, lines_path: [*:0]const u8, session_path: [*:0]const u8) void {
    const r_read64 = wl.runSlice(.a2, alloc, lines_path, .read64k);
    const r_mmap_dem = wl.runSlice(.a2, alloc, lines_path, .mmap_demand);
    const r_mmap_pop = wl.runSlice(.a2, alloc, lines_path, .mmap_populate);
    const r_uring_sl = runSliceIoUring(alloc, lines_path);

    if (r_read64.checksum != r_mmap_dem.checksum or
        r_mmap_dem.checksum != r_mmap_pop.checksum or
        r_mmap_pop.checksum != r_uring_sl.checksum)
    {
        @panic("read_file_slice checksum mismatch across I/O backends!");
    }

    const s_posix = wl.runSessionDelta(.a2, alloc, session_path);
    const s_uring = runSessionDeltaIoUring(alloc, session_path);
    if (s_posix.checksum != s_uring.checksum) {
        @panic("session_delta checksum mismatch between POSIX and io_uring!");
    }

    _ = c.printf(
        "IO_AB slice_read64k_ms=%.3f slice_mmap_demand_ms=%.3f slice_mmap_populate_ms=%.3f slice_uring_ms=%.3f slice_chk=%016llx " ++
            "sess_posix_ms=%.3f sess_uring_ms=%.3f sess_chk=%016llx\n",
        r_read64.elapsed_ms,
        r_mmap_dem.elapsed_ms,
        r_mmap_pop.elapsed_ms,
        r_uring_sl.elapsed_ms,
        @as(c_ulonglong, r_uring_sl.checksum),
        s_posix.elapsed_ms,
        s_uring.elapsed_ms,
        @as(c_ulonglong, s_uring.checksum),
    );
}

// ============================================================================
// 3. Warm Resident Unix-Socket Daemon (epoll vs io_uring IPC + batching)
// ============================================================================

const TurnReq = extern struct {
    seq: u32,
    offset: u32,
    limit: u32,
    cmd: u32, // 0 = turn dispatch, 1 = shutdown
};

const TurnResp = extern struct {
    seq: u32,
    total_lines: u32,
    bytes: u32,
    crc32: u32,
    state_hash: u64,
};

fn recvExactPosix(fd: c_int, buf: []u8) bool {
    var got: usize = 0;
    while (got < buf.len) {
        const n = c.read(fd, buf.ptr + got, buf.len - got);
        if (n <= 0) return false;
        got += @intCast(n);
    }
    return true;
}

fn sendExactPosix(fd: c_int, buf: []const u8) bool {
    var sent: usize = 0;
    while (sent < buf.len) {
        const n = c.write(fd, buf.ptr + sent, buf.len - sent);
        if (n <= 0) return false;
        sent += @intCast(n);
    }
    return true;
}

fn recvExactUring(ring: *linux.IoUring, fd: c_int, buf: []u8) bool {
    var got: usize = 0;
    while (got < buf.len) {
        _ = ring.recv(10, fd, .{ .buffer = buf[got..] }, 0) catch return false;
        _ = ring.submit_and_wait(1) catch return false;
        const cqe = ring.copy_cqe() catch return false;
        if (cqe.res <= 0) return false;
        got += @intCast(cqe.res);
    }
    return true;
}

fn sendExactUring(ring: *linux.IoUring, fd: c_int, buf: []const u8) bool {
    var sent: usize = 0;
    while (sent < buf.len) {
        _ = ring.send(11, fd, buf[sent..], 0) catch return false;
        _ = ring.submit_and_wait(1) catch return false;
        const cqe = ring.copy_cqe() catch return false;
        if (cqe.res <= 0) return false;
        sent += @intCast(cqe.res);
    }
    return true;
}

fn cmpU64(_: void, a: u64, b: u64) bool {
    return a < b;
}

/// Self-contained warm resident Unix-socket daemon benchmark:
/// forks a warm resident daemon holding mapped fixture + AVL state in RAM,
/// connects over AF_UNIX SOCK_STREAM, and dispatches `reqs` turns via either
/// `epoll` + read/write or `io_uring` recv/send, with configurable SO_RCVBUF & batching.
pub fn runWarmDaemonBench(
    alloc: std.mem.Allocator,
    sock_path: [*:0]const u8,
    lines_path: [*:0]const u8,
    use_uring: bool,
    reqs: usize,
    rcvbuf: c_int,
    batch_sz: usize,
) void {
    _ = c.unlink(sock_path);

    const srv = c_net.socket(c_net.AF_UNIX, c_net.SOCK_STREAM, 0);
    if (srv < 0) @panic("socket failed");

    if (rcvbuf > 0) {
        var val = rcvbuf;
        _ = c_net.setsockopt(srv, c_net.SOL_SOCKET, c_net.SO_RCVBUF, &val, @sizeOf(c_int));
        _ = c_net.setsockopt(srv, c_net.SOL_SOCKET, c_net.SO_SNDBUF, &val, @sizeOf(c_int));
    }

    var addr: c_net.struct_sockaddr_un = std.mem.zeroes(c_net.struct_sockaddr_un);
    addr.sun_family = c_net.AF_UNIX;
    const sp = std.mem.span(sock_path);
    @memcpy(addr.sun_path[0..sp.len], sp);

    if (c_net.bind(srv, @ptrCast(&addr), @sizeOf(c_net.struct_sockaddr_un)) != 0) @panic("bind failed");
    if (c_net.listen(srv, 4) != 0) @panic("listen failed");

    const pid = c.fork();
    if (pid < 0) @panic("fork failed");

    if (pid == 0) {
        // ---- Warm Resident Daemon Child ----
        // Keep lines_20k.txt permanently mapped in RAM + persistent AVL state hot
        const lfd = c.open(lines_path, c.O_RDONLY);
        if (lfd < 0) c._exit(2);
        const lsz = wl.fileSizeFd(lfd);
        if (lsz == 0) c._exit(3);
        const raw = c.mmap(null, lsz, c.PROT_READ, c.MAP_PRIVATE | c.MAP_POPULATE, lfd, 0);
        if (raw == c.MAP_FAILED) c._exit(4);
        const mapped: []const u8 = @as([*]const u8, @ptrCast(raw))[0..lsz];

        const Ctx = wl.AvlCtx(true);
        var avl = Ctx.init(alloc);
        var root: ?*wl.AvlNode = null;
        // Pre-warm resident session tree with 256 turns
        for (0..256) |k| {
            root = avl.insert(root, @intCast(k), .{ .seq = @intCast(k), .role = 0, .tokens = 42, .hash = k *% 131 });
        }

        var out_buf: std.ArrayList(u8) = .empty;
        out_buf.ensureTotalCapacity(alloc, 20480) catch c._exit(5);

        const cli = c_net.accept(srv, null, null);
        if (cli < 0) c._exit(6);
        if (rcvbuf > 0) {
            var val = rcvbuf;
            _ = c_net.setsockopt(cli, c_net.SOL_SOCKET, c_net.SO_RCVBUF, &val, @sizeOf(c_int));
            _ = c_net.setsockopt(cli, c_net.SOL_SOCKET, c_net.SO_SNDBUF, &val, @sizeOf(c_int));
        }

        if (use_uring) {
            var ring = linux.IoUring.init(16, 0) catch c._exit(7);
            defer ring.deinit();
            var req_batch: [16]TurnReq = undefined;
            var resp_batch: [16]TurnResp = undefined;
            const b = @min(batch_sz, 16);
            while (true) {
                const req_bytes = std.mem.sliceAsBytes(req_batch[0..b]);
                if (!recvExactUring(&ring, cli, req_bytes)) break;
                var stop = false;
                for (0..b) |i| {
                    const rq = req_batch[i];
                    if (rq.cmd == 1) {
                        stop = true;
                        resp_batch[i] = std.mem.zeroes(TurnResp);
                        continue;
                    }
                    const sl = wl.scanMappedSliceNeon(alloc, mapped, @intCast(rq.offset), @intCast(rq.limit), 16384, &out_buf);
                    const crc = simd.crc32Hw(0, out_buf.items);
                    root = avl.insert(root, @intCast(rq.seq % 1024), .{
                        .seq = @intCast(rq.seq),
                        .role = @intCast(rq.seq & 3),
                        .tokens = @intCast(out_buf.items.len / 4),
                        .hash = crc,
                    });
                    resp_batch[i] = .{
                        .seq = rq.seq,
                        .total_lines = @intCast(sl.total_lines),
                        .bytes = @intCast(out_buf.items.len),
                        .crc32 = crc,
                        .state_hash = root.?.val.hash ^ @as(u64, @intCast(root.?.height)),
                    };
                }
                if (stop) break;
                _ = sendExactUring(&ring, cli, std.mem.sliceAsBytes(resp_batch[0..b]));
            }
        } else {
            const epfd = c_net.epoll_create1(0);
            if (epfd < 0) c._exit(8);
            var ev = c_net.struct_epoll_event{
                .events = c_net.EPOLLIN,
                .data = .{ .fd = cli },
            };
            if (c_net.epoll_ctl(epfd, c_net.EPOLL_CTL_ADD, cli, &ev) != 0) c._exit(9);

            var req_batch: [16]TurnReq = undefined;
            var resp_batch: [16]TurnResp = undefined;
            const b = @min(batch_sz, 16);
            while (true) {
                var out_ev: c_net.struct_epoll_event = undefined;
                const nev = c_net.epoll_wait(epfd, &out_ev, 1, 5000);
                if (nev <= 0) break;
                const req_bytes = std.mem.sliceAsBytes(req_batch[0..b]);
                if (!recvExactPosix(cli, req_bytes)) break;
                var stop = false;
                for (0..b) |i| {
                    const rq = req_batch[i];
                    if (rq.cmd == 1) {
                        stop = true;
                        resp_batch[i] = std.mem.zeroes(TurnResp);
                        continue;
                    }
                    const sl = wl.scanMappedSliceNeon(alloc, mapped, @intCast(rq.offset), @intCast(rq.limit), 16384, &out_buf);
                    const crc = simd.crc32Hw(0, out_buf.items);
                    root = avl.insert(root, @intCast(rq.seq % 1024), .{
                        .seq = @intCast(rq.seq),
                        .role = @intCast(rq.seq & 3),
                        .tokens = @intCast(out_buf.items.len / 4),
                        .hash = crc,
                    });
                    resp_batch[i] = .{
                        .seq = rq.seq,
                        .total_lines = @intCast(sl.total_lines),
                        .bytes = @intCast(out_buf.items.len),
                        .crc32 = crc,
                        .state_hash = root.?.val.hash ^ @as(u64, @intCast(root.?.height)),
                    };
                }
                if (stop) break;
                _ = sendExactPosix(cli, std.mem.sliceAsBytes(resp_batch[0..b]));
            }
            _ = c.close(epfd);
        }

        avl.release(root);
        avl.deinit();
        _ = c.close(cli);
        _ = c.close(srv);
        _ = c.munmap(raw, lsz);
        _ = c.close(lfd);
        c._exit(0);
    }

    // ---- Client Parent ----
    _ = c.close(srv);
    const cli = c_net.socket(c_net.AF_UNIX, c_net.SOCK_STREAM, 0);
    if (cli < 0) @panic("client socket failed");
    if (rcvbuf > 0) {
        var val = rcvbuf;
        _ = c_net.setsockopt(cli, c_net.SOL_SOCKET, c_net.SO_RCVBUF, &val, @sizeOf(c_int));
        _ = c_net.setsockopt(cli, c_net.SOL_SOCKET, c_net.SO_SNDBUF, &val, @sizeOf(c_int));
    }
    if (c_net.connect(cli, @ptrCast(&addr), @sizeOf(c_net.struct_sockaddr_un)) != 0) @panic("connect failed");

    const b = @min(batch_sz, 16);
    const rounds = (reqs + b - 1) / b;
    const samples = alloc.alloc(u64, rounds) catch @panic("oom");
    defer alloc.free(samples);

    var req_batch: [16]TurnReq = undefined;
    var resp_batch: [16]TurnResp = undefined;
    var checksum: u64 = wl.FNV_OFFSET;
    var total_ns: u64 = 0;

    // 10 warmup rounds
    for (0..10) |w| {
        for (0..b) |i| {
            req_batch[i] = .{ .seq = @intCast(w * b + i), .offset = @intCast(((w + i) % 4) * 4000), .limit = 40, .cmd = 0 };
        }
        _ = sendExactPosix(cli, std.mem.sliceAsBytes(req_batch[0..b]));
        _ = recvExactPosix(cli, std.mem.sliceAsBytes(resp_batch[0..b]));
    }

    const wall0 = wl.nowNs();
    for (0..rounds) |r| {
        for (0..b) |i| {
            const seq = r * b + i;
            req_batch[i] = .{
                .seq = @intCast(seq),
                .offset = @intCast((seq % 4) * 5000),
                .limit = 40,
                .cmd = 0,
            };
        }
        const t0 = wl.nowNs();
        _ = sendExactPosix(cli, std.mem.sliceAsBytes(req_batch[0..b]));
        _ = recvExactPosix(cli, std.mem.sliceAsBytes(resp_batch[0..b]));
        const t1 = wl.nowNs();
        const per_turn_ns = (t1 - t0) / b;
        samples[r] = per_turn_ns;
        total_ns += (t1 - t0);
        for (0..b) |i| {
            checksum = wl.fnvU64(checksum, resp_batch[i].crc32);
            checksum = wl.fnvU64(checksum, resp_batch[i].total_lines);
        }
    }
    const wall1 = wl.nowNs();

    // Send shutdown frame
    for (0..b) |i| req_batch[i] = .{ .seq = 0, .offset = 0, .limit = 0, .cmd = 1 };
    _ = sendExactPosix(cli, std.mem.sliceAsBytes(req_batch[0..b]));
    _ = c.close(cli);

    var status: c_int = 0;
    _ = linux.waitpid(pid, @ptrCast(&status), 0);
    _ = c.unlink(sock_path);

    std.mem.sort(u64, samples, {}, cmpU64);
    const min_us = @as(f64, @floatFromInt(samples[0])) / 1e3;
    const p50_us = @as(f64, @floatFromInt(samples[(rounds - 1) / 2])) / 1e3;
    const p95_idx = @min((95 * (rounds - 1) + 99) / 100, rounds - 1);
    const p95_us = @as(f64, @floatFromInt(samples[p95_idx])) / 1e3;
    const mean_us = @as(f64, @floatFromInt(total_ns)) / (@as(f64, @floatFromInt(rounds * b)) * 1e3);
    const tps = @as(f64, @floatFromInt(rounds * b)) / (@as(f64, @floatFromInt(wall1 - wall0)) / 1e9);

    _ = c.printf(
        "DAEMON mode=%s reqs=%zu batch=%zu rcvbuf=%d min_us=%.1f p50_us=%.1f p95_us=%.1f mean_us=%.1f turns_per_s=%.1f checksum=%016llx\n",
        @as([*:0]const u8, if (use_uring) "io_uring" else "epoll"),
        @as(usize, rounds * b),
        @as(usize, b),
        rcvbuf,
        min_us,
        p50_us,
        p95_us,
        mean_us,
        tps,
        @as(c_ulonglong, checksum),
    );
}
