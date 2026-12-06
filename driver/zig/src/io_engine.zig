const std = @import("std");
const linux = std.os.linux;
const simd = @import("simd.zig");

const c = @cImport({
    @cInclude("fcntl.h");
    @cInclude("unistd.h");
    @cInclude("errno.h");
});

pub const Backend = enum {
    io_uring,
    pread,

    pub fn name(self: Backend) []const u8 {
        return switch (self) {
            .io_uring => "io_uring",
            .pread => "pread",
        };
    }
};

pub const SliceOut = struct {
    total_lines: i64,
    truncated: bool,
    crc32: u32,
    backend: Backend,
};

const SliceScanner = struct {
    offset: i64,
    limit: i64,
    max_bytes: usize,
    line: i64 = 0,
    total_lines: i64 = 0,
    saw_any: bool = false,
    last_was_nl: bool = false,
    truncated: bool = false,

    fn feed(self: *SliceScanner, alloc: std.mem.Allocator, out: *std.ArrayList(u8), chunk: []const u8) !void {
        if (chunk.len == 0) return;
        self.saw_any = true;
        self.last_was_nl = chunk[chunk.len - 1] == '\n';

        if (self.limit <= 0 or self.truncated or (self.line >= self.offset and (self.line - self.offset) >= self.limit)) {
            const nls: i64 = @intCast(simd.countNewlines(chunk));
            self.total_lines += nls;
            self.line += nls;
            return;
        }

        if (self.line < self.offset) {
            const nls: i64 = @intCast(simd.countNewlines(chunk));
            if (self.line + nls < self.offset) {
                self.total_lines += nls;
                self.line += nls;
                return;
            }
        }

        var pos: usize = 0;
        while (pos < chunk.len) {
            if (self.truncated or (self.line >= self.offset and (self.line - self.offset) >= self.limit)) {
                const nls: i64 = @intCast(simd.countNewlines(chunk[pos..]));
                self.total_lines += nls;
                self.line += nls;
                break;
            }
            const slice = chunk[pos..];
            const rel = simd.findByte(slice, '\n');
            const has_nl = rel < slice.len;
            const span = if (has_nl) rel + 1 else slice.len;
            if (self.line >= self.offset and (self.line - self.offset) < self.limit and !self.truncated) {
                var want = span;
                if (out.items.len >= self.max_bytes) {
                    self.truncated = true;
                    want = 0;
                } else if (want > self.max_bytes - out.items.len) {
                    self.truncated = true;
                    want = self.max_bytes - out.items.len;
                }
                if (want > 0) try out.appendSlice(alloc, slice[0..want]);
            }
            pos += span;
            if (has_nl) {
                self.total_lines += 1;
                self.line += 1;
            }
        }
    }

    fn finish(self: *SliceScanner, out: *std.ArrayList(u8)) void {
        if (self.saw_any and !self.last_was_nl) self.total_lines += 1;
        if (out.items.len > 0 and out.items[out.items.len - 1] == '\n') {
            out.items.len -= 1;
        }
    }
};

fn fileSizeFd(fd: c_int) usize {
    const end = c.lseek(fd, 0, c.SEEK_END);
    if (end <= 0) return 0;
    _ = c.lseek(fd, 0, c.SEEK_SET);
    return @intCast(end);
}

pub const IoEngine = struct {
    ring: ?linux.IoUring = null,
    backend: Backend = .pread,

    pub fn init() IoEngine {
        if (linux.IoUring.init(16, 0)) |r| {
            return .{ .ring = r, .backend = .io_uring };
        } else |_| {
            return .{ .ring = null, .backend = .pread };
        }
    }

    pub fn deinit(self: *IoEngine) void {
        if (self.ring) |*r| {
            r.deinit();
            self.ring = null;
        }
    }

    pub fn readFileSlice(
        self: *IoEngine,
        alloc: std.mem.Allocator,
        path_z: [*:0]const u8,
        offset_in: i64,
        limit_in: i64,
        max_bytes: usize,
        out: *std.ArrayList(u8),
    ) !SliceOut {
        const fd = c.open(path_z, c.O_RDONLY | c.O_CLOEXEC);
        if (fd < 0) return error.OpenFailed;
        defer _ = c.close(fd);

        const offset: i64 = if (offset_in < 0) 0 else offset_in;
        const limit: i64 = if (limit_in < 0) 0 else limit_in;
        const sz = fileSizeFd(fd);

        out.clearRetainingCapacity();
        if (sz == 0) {
            return .{
                .total_lines = 0,
                .truncated = false,
                .crc32 = 0,
                .backend = self.backend,
            };
        }

        if (self.ring) |*ring| {
            return readSliceIoUring(ring, alloc, fd, sz, offset, limit, max_bytes, out);
        }
        return readSlicePread(alloc, fd, sz, offset, limit, max_bytes, out);
    }

    fn readSliceIoUring(
        ring: *linux.IoUring,
        alloc: std.mem.Allocator,
        fd: c_int,
        sz: usize,
        offset: i64,
        limit: i64,
        max_bytes: usize,
        out: *std.ArrayList(u8),
    ) !SliceOut {
        const CHUNK: usize = 65536;
        var bufs: [2][CHUNK]u8 = undefined;
        var file_off: usize = 0;
        var inflight: usize = 0;

        var slot: usize = 0;
        while (slot < 2 and file_off < sz) : (slot += 1) {
            const want = @min(CHUNK, sz - file_off);
            _ = try ring.read(slot, fd, .{ .buffer = bufs[slot][0..want] }, file_off);
            file_off += want;
            inflight += 1;
        }
        _ = try ring.submit();

        var scanner = SliceScanner{
            .offset = offset,
            .limit = limit,
            .max_bytes = max_bytes,
        };

        var next_slot: usize = 0;
        var pending_res: [2]?usize = .{ null, null };

        while (inflight > 0) {
            while (pending_res[next_slot] == null) {
                const cqe = try ring.copy_cqe();
                if (cqe.res < 0) return error.IoReadFailed;
                const s: usize = @intCast(cqe.user_data);
                pending_res[s] = @intCast(cqe.res);
            }
            const read_count = pending_res[next_slot].?;
            pending_res[next_slot] = null;
            inflight -= 1;

            try scanner.feed(alloc, out, bufs[next_slot][0..read_count]);

            if (file_off < sz) {
                const want = @min(CHUNK, sz - file_off);
                _ = try ring.read(next_slot, fd, .{ .buffer = bufs[next_slot][0..want] }, file_off);
                _ = try ring.submit();
                file_off += want;
                inflight += 1;
            }
            next_slot ^= 1;
        }

        scanner.finish(out);
        return .{
            .total_lines = scanner.total_lines,
            .truncated = scanner.truncated,
            .crc32 = simd.crc32(0, out.items),
            .backend = .io_uring,
        };
    }

    fn readSlicePread(
        alloc: std.mem.Allocator,
        fd: c_int,
        sz: usize,
        offset: i64,
        limit: i64,
        max_bytes: usize,
        out: *std.ArrayList(u8),
    ) !SliceOut {
        const CHUNK: usize = 65536;
        var buf: [CHUNK]u8 = undefined;
        var file_off: usize = 0;

        var scanner = SliceScanner{
            .offset = offset,
            .limit = limit,
            .max_bytes = max_bytes,
        };

        while (file_off < sz) {
            const want = @min(CHUNK, sz - file_off);
            const n = c.pread(fd, &buf, want, @intCast(file_off));
            if (n < 0) {
                if (std.c._errno().* == c.EINTR) continue;
                return error.IoReadFailed;
            }
            if (n == 0) break;
            const got: usize = @intCast(n);
            try scanner.feed(alloc, out, buf[0..got]);
            file_off += got;
        }

        scanner.finish(out);
        return .{
            .total_lines = scanner.total_lines,
            .truncated = scanner.truncated,
            .crc32 = simd.crc32(0, out.items),
            .backend = .pread,
        };
    }
};

/// Persistent append-only POSIX file writer for incremental JSONL session deltas.
pub const SessionLog = struct {
    fd: c_int = -1,

    pub fn open(path_z: [*:0]const u8) !SessionLog {
        const fd = c.open(path_z, c.O_CREAT | c.O_WRONLY | c.O_APPEND | c.O_CLOEXEC, @as(c_uint, 0o644));
        if (fd < 0) return error.SessionLogOpenFailed;
        return .{ .fd = fd };
    }

    pub fn close(self: *SessionLog) void {
        if (self.fd >= 0) {
            _ = c.close(self.fd);
            self.fd = -1;
        }
    }

    pub fn appendBytes(self: *SessionLog, data: []const u8) !void {
        if (self.fd < 0) return;
        var sent: usize = 0;
        while (sent < data.len) {
            const n = c.write(self.fd, data.ptr + sent, data.len - sent);
            if (n < 0) {
                if (std.c._errno().* == c.EINTR) continue;
                return error.SessionLogWriteFailed;
            }
            if (n == 0) return error.SessionLogWriteFailed;
            sent += @intCast(n);
        }
    }
};
