const std = @import("std");
const simd = @import("simd.zig");

pub const c = @cImport({
    @cInclude("stdio.h");
    @cInclude("stdlib.h");
    @cInclude("string.h");
    @cInclude("fcntl.h");
    @cInclude("unistd.h");
    @cInclude("sys/stat.h");
    @cInclude("sys/mman.h");
    @cInclude("sys/resource.h");
    @cInclude("time.h");
});

pub const Step = enum {
    a0,
    a1,
    a2,
    a3,
    a4,

    pub inline fn hasNeon(self: Step) bool {
        return self != .a0;
    }

    pub inline fn hasMemOpt(self: Step) bool {
        return self == .a2 or self == .a3 or self == .a4;
    }
};

pub const FNV_OFFSET: u64 = 0xcbf29ce484222325;
pub const FNV_PRIME: u64 = 0x100000001b3;

pub inline fn fnvByte(h: u64, b: u8) u64 {
    return (h ^ @as(u64, b)) *% FNV_PRIME;
}

pub inline fn fnvU64(h: u64, v: u64) u64 {
    return (h ^ v) *% FNV_PRIME;
}

pub inline fn fnvBytes(h_in: u64, slice: []const u8) u64 {
    var h = h_in;
    for (slice) |b| {
        h = fnvByte(h, b);
    }
    return h;
}

pub inline fn rngU32(state: *u64) u32 {
    state.* = state.* *% 6364136223846793005 +% 1442695040888963407;
    return @truncate(state.* >> 32);
}

const Timespec = extern struct {
    tv_sec: i64,
    tv_nsec: i64,
};

extern "c" fn clock_gettime(clk_id: c_int, tp: *Timespec) c_int;

pub fn nowNs() u64 {
    var ts: Timespec = .{ .tv_sec = 0, .tv_nsec = 0 };
    _ = clock_gettime(1, &ts);
    return @as(u64, @intCast(ts.tv_sec)) * 1_000_000_000 + @as(u64, @intCast(ts.tv_nsec));
}

pub fn readVmHwmKib() c_long {
    const fp = c.fopen("/proc/self/status", "r") orelse return -1;
    defer _ = c.fclose(fp);
    var line: [256]u8 = undefined;
    while (c.fgets(&line, line.len, fp) != null) {
        if (std.mem.startsWith(u8, &line, "VmHWM:")) {
            return c.strtol(@ptrCast(&line[6]), null, 10);
        }
    }
    return -1;
}

pub fn readRuMaxRssKib() c_long {
    var ru: c.struct_rusage = std.mem.zeroes(c.struct_rusage);
    if (c.getrusage(0, &ru) != 0) return -1;
    return ru.ru_maxrss;
}

// ============================================================================
// Workload 1: read_file_slice (20k-line file, offsets {0, 8000, 15000, 19500})
// ============================================================================

pub const SliceMode = enum {
    auto,
    read64k,
    mmap_demand,
    mmap_populate,
};

pub const SliceResult = struct {
    checksum: u64 = FNV_OFFSET,
    crc32: u32 = 0,
    total_lines_sum: u64 = 0,
    bytes_out: u64 = 0,
    elapsed_ms: f64 = 0,
};

pub const SliceScanOut = struct {
    total_lines: i64,
    truncated: bool,
};

pub inline fn fileSizeFd(fd: c_int) usize {
    const end = c.lseek(fd, 0, c.SEEK_END);
    if (end <= 0) return 0;
    _ = c.lseek(fd, 0, c.SEEK_SET);
    return @intCast(end);
}

fn readFileSliceA0(
    alloc: std.mem.Allocator,
    path: [*:0]const u8,
    offset: i64,
    limit: i64,
    max_bytes: usize,
    out: *std.ArrayList(u8),
) SliceScanOut {
    const f = c.fopen(path, "rb") orelse @panic("fopen lines failed");
    defer _ = c.fclose(f);

    out.clearRetainingCapacity();
    var read_buf: [8192]u8 = undefined;
    var line: i64 = 0;
    var total_lines: i64 = 0;
    var saw_any = false;
    var last_was_nl = false;
    var truncated = false;

    while (true) {
        const read_count = c.fread(&read_buf, 1, read_buf.len, f);
        if (read_count == 0) break;
        saw_any = true;
        if (truncated or (line >= offset and (line - offset) >= limit)) {
            const nl_count: i64 = @intCast(simd.countNewlinesA0(read_buf[0..read_count]));
            total_lines += nl_count;
            line += nl_count;
        } else {
            var pos: usize = 0;
            while (pos < read_count) {
                const slice = read_buf[pos..read_count];
                const rel = simd.findByteA0(slice, '\n');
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
        last_was_nl = read_buf[read_count - 1] == '\n';
        if (read_count < read_buf.len) break;
    }

    if (saw_any and !last_was_nl) total_lines += 1;
    while (out.items.len > 0 and out.items[out.items.len - 1] == '\n') {
        out.items.len -= 1;
    }
    return .{ .total_lines = total_lines, .truncated = truncated };
}

pub fn scanMappedSliceNeon(
    alloc: std.mem.Allocator,
    data: []const u8,
    offset: i64,
    limit: i64,
    max_bytes: usize,
    out: *std.ArrayList(u8),
) SliceScanOut {
    out.clearRetainingCapacity();
    if (data.len == 0) return .{ .total_lines = 0, .truncated = false };

    const last_was_nl = data[data.len - 1] == '\n';
    var line: i64 = 0;
    var total_lines: i64 = 0;
    var truncated = false;
    var pos: usize = 0;
    const BLOCK: usize = 65536;

    // Pre-offset 64 KiB block skip via 4x16B unrolled NEON accumulator
    while (line < offset and pos < data.len) {
        const end = @min(pos + BLOCK, data.len);
        const nls: i64 = @intCast(simd.countNewlinesNeon(data[pos..end]));
        if (line + nls < offset) {
            total_lines += nls;
            line += nls;
            pos = end;
        } else {
            break;
        }
    }

    // Fine-grained NEON line scan across the requested window
    while (pos < data.len) {
        if (truncated or (line >= offset and (line - offset) >= limit)) {
            const nls: i64 = @intCast(simd.countNewlinesNeon(data[pos..]));
            total_lines += nls;
            line += nls;
            break;
        }
        const slice = data[pos..];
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

    if (!last_was_nl) total_lines += 1;
    while (out.items.len > 0 and out.items[out.items.len - 1] == '\n') {
        out.items.len -= 1;
    }
    return .{ .total_lines = total_lines, .truncated = truncated };
}

fn readFileSliceMmap(
    alloc: std.mem.Allocator,
    path: [*:0]const u8,
    offset: i64,
    limit: i64,
    max_bytes: usize,
    populate: bool,
    out: *std.ArrayList(u8),
) SliceScanOut {
    const fd = c.open(path, c.O_RDONLY);
    if (fd < 0) @panic("open lines failed");
    defer _ = c.close(fd);

    const sz = fileSizeFd(fd);
    if (sz == 0) {
        out.clearRetainingCapacity();
        return .{ .total_lines = 0, .truncated = false };
    }

    const flags: c_int = if (populate) (c.MAP_PRIVATE | c.MAP_POPULATE) else c.MAP_PRIVATE;
    const raw = c.mmap(null, sz, c.PROT_READ, flags, fd, 0);
    if (raw == c.MAP_FAILED) @panic("mmap failed");
    defer _ = c.munmap(raw, sz);
    _ = c.madvise(raw, sz, c.MADV_SEQUENTIAL);

    const data: [*]const u8 = @ptrCast(raw);
    return scanMappedSliceNeon(alloc, data[0..sz], offset, limit, max_bytes, out);
}

pub fn readFileSliceRead64k(
    alloc: std.mem.Allocator,
    path: [*:0]const u8,
    offset: i64,
    limit: i64,
    max_bytes: usize,
    out: *std.ArrayList(u8),
) SliceScanOut {
    const fd = c.open(path, c.O_RDONLY);
    if (fd < 0) @panic("open lines failed");
    defer _ = c.close(fd);

    out.clearRetainingCapacity();
    var read_buf: [65536]u8 = undefined;
    var line: i64 = 0;
    var total_lines: i64 = 0;
    var saw_any = false;
    var last_was_nl = false;
    var truncated = false;

    while (true) {
        const n_raw = c.read(fd, &read_buf, read_buf.len);
        if (n_raw <= 0) break;
        const read_count: usize = @intCast(n_raw);
        saw_any = true;
        last_was_nl = read_buf[read_count - 1] == '\n';

        if (truncated or (line >= offset and (line - offset) >= limit)) {
            const nls: i64 = @intCast(simd.countNewlinesNeon(read_buf[0..read_count]));
            total_lines += nls;
            line += nls;
            continue;
        }
        if (line < offset) {
            const nls: i64 = @intCast(simd.countNewlinesNeon(read_buf[0..read_count]));
            if (line + nls < offset) {
                total_lines += nls;
                line += nls;
                continue;
            }
        }

        var pos: usize = 0;
        while (pos < read_count) {
            if (truncated or (line >= offset and (line - offset) >= limit)) {
                const nls: i64 = @intCast(simd.countNewlinesNeon(read_buf[pos..read_count]));
                total_lines += nls;
                line += nls;
                break;
            }
            const slice = read_buf[pos..read_count];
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

    if (saw_any and !last_was_nl) total_lines += 1;
    while (out.items.len > 0 and out.items[out.items.len - 1] == '\n') {
        out.items.len -= 1;
    }
    return .{ .total_lines = total_lines, .truncated = truncated };
}

pub fn runSlice(comptime step: Step, alloc: std.mem.Allocator, lines_path: [*:0]const u8, mode: SliceMode) SliceResult {
    var res = SliceResult{};
    const offsets = [_]i64{ 0, 8000, 15000, 19500 };
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    out.ensureTotalCapacity(alloc, 20480) catch @panic("oom");

    const t0 = nowNs();
    for (0..25) |_| {
        for (offsets) |off| {
            const r = if (comptime !step.hasNeon())
                readFileSliceA0(alloc, lines_path, off, 200, 65536, &out)
            else switch (mode) {
                .read64k => readFileSliceRead64k(alloc, lines_path, off, 200, 65536, &out),
                .mmap_populate => readFileSliceMmap(alloc, lines_path, off, 200, 65536, true, &out),
                .mmap_demand, .auto => readFileSliceMmap(alloc, lines_path, off, 200, 65536, false, &out),
            };
            res.total_lines_sum += @intCast(r.total_lines);
            res.bytes_out += out.items.len;
            res.checksum = fnvU64(res.checksum, @intCast(r.total_lines));
            res.checksum = fnvU64(res.checksum, if (r.truncated) 1 else 0);
            res.checksum = fnvBytes(res.checksum, out.items);
            res.crc32 = if (comptime step.hasNeon())
                simd.crc32Hw(res.crc32, out.items)
            else
                simd.crc32Sw(res.crc32, out.items);
        }
    }
    const t1 = nowNs();
    res.elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    return res;
}

// ============================================================================
// Workload 2: JSON 2k RT (2,000x structured agent message encode + decode)
// ============================================================================

const JsonPart = struct {
    type: []const u8 = "",
    text: []const u8 = "",
};

const JsonMsg = struct {
    id: []const u8 = "",
    role: []const u8 = "",
    content: []JsonPart = &.{},
    meta_ok: bool = false,
    meta_seq: i64 = 0,
    meta_score: i64 = 0,
};

pub inline fn appendJsonEscaped(comptime neon: bool, alloc: std.mem.Allocator, out: *std.ArrayList(u8), s: []const u8) void {
    out.append(alloc, '"') catch @panic("oom");
    var start: usize = 0;
    while (start < s.len) {
        const rel = if (comptime neon) simd.scanJsonStringNeon(s[start..]) else simd.scanJsonStringA0(s[start..]);
        if (rel > 0) out.appendSlice(alloc, s[start .. start + rel]) catch @panic("oom");
        const i = start + rel;
        if (i >= s.len) break;
        const ch = s[i];
        switch (ch) {
            '"' => out.appendSlice(alloc, "\\\"") catch @panic("oom"),
            '\\' => out.appendSlice(alloc, "\\\\") catch @panic("oom"),
            0x08 => out.appendSlice(alloc, "\\b") catch @panic("oom"),
            0x0c => out.appendSlice(alloc, "\\f") catch @panic("oom"),
            '\n' => out.appendSlice(alloc, "\\n") catch @panic("oom"),
            '\r' => out.appendSlice(alloc, "\\r") catch @panic("oom"),
            '\t' => out.appendSlice(alloc, "\\t") catch @panic("oom"),
            else => {
                const hex = "0123456789abcdef";
                const ubuf = [6]u8{ '\\', 'u', '0', '0', hex[ch >> 4], hex[ch & 0x0f] };
                out.appendSlice(alloc, &ubuf) catch @panic("oom");
            },
        }
        start = i + 1;
    }
    out.append(alloc, '"') catch @panic("oom");
}

pub inline fn appendI64(comptime fast: bool, alloc: std.mem.Allocator, out: *std.ArrayList(u8), v: i64) void {
    if (comptime fast) {
        var buf: [24]u8 = undefined;
        out.appendSlice(alloc, simd.formatI64Fast(&buf, v)) catch @panic("oom");
    } else {
        var buf: [32]u8 = undefined;
        const s = std.fmt.bufPrint(&buf, "{d}", .{v}) catch "0";
        out.appendSlice(alloc, s) catch @panic("oom");
    }
}

fn encodeMsg(comptime step: Step, alloc: std.mem.Allocator, out: *std.ArrayList(u8), m: *const JsonMsg) void {
    const neon = comptime step.hasNeon();
    out.clearRetainingCapacity();
    out.appendSlice(alloc, "{\"id\":") catch @panic("oom");
    appendJsonEscaped(neon, alloc, out, m.id);
    out.appendSlice(alloc, ",\"role\":") catch @panic("oom");
    appendJsonEscaped(neon, alloc, out, m.role);
    out.appendSlice(alloc, ",\"content\":[") catch @panic("oom");
    for (m.content, 0..) |part, i| {
        if (i > 0) out.append(alloc, ',') catch @panic("oom");
        out.appendSlice(alloc, "{\"type\":") catch @panic("oom");
        appendJsonEscaped(neon, alloc, out, part.type);
        out.appendSlice(alloc, ",\"text\":") catch @panic("oom");
        appendJsonEscaped(neon, alloc, out, part.text);
        out.append(alloc, '}') catch @panic("oom");
    }
    out.appendSlice(alloc, "],\"meta\":{\"ok\":") catch @panic("oom");
    out.appendSlice(alloc, if (m.meta_ok) "true" else "false") catch @panic("oom");
    out.appendSlice(alloc, ",\"seq\":") catch @panic("oom");
    appendI64(neon, alloc, out, m.meta_seq);
    out.appendSlice(alloc, ",\"score\":") catch @panic("oom");
    appendI64(neon, alloc, out, m.meta_score);
    out.appendSlice(alloc, "}}") catch @panic("oom");
}

fn JsonDecoder(comptime neon: bool) type {
    return struct {
        const Self = @This();
        buf: []const u8,
        pos: usize = 0,
        alloc: std.mem.Allocator,

        inline fn skipWs(self: *Self) void {
            while (self.pos < self.buf.len) {
                const ch = self.buf[self.pos];
                if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') {
                    self.pos += 1;
                } else break;
            }
        }

        inline fn hexVal(ch: u8) u32 {
            if (ch >= '0' and ch <= '9') return ch - '0';
            if (ch >= 'a' and ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' and ch <= 'F') return ch - 'A' + 10;
            return 0;
        }

        fn parseStringKey(self: *Self) []const u8 {
            if (self.pos >= self.buf.len or self.buf[self.pos] != '"') return "";
            self.pos += 1;
            const start = self.pos;
            const rel = if (comptime neon) simd.scanJsonStringNeon(self.buf[self.pos..]) else simd.scanJsonStringA0(self.buf[self.pos..]);
            self.pos += rel;
            if (self.pos < self.buf.len and self.buf[self.pos] == '"') {
                const key = self.buf[start..self.pos];
                self.pos += 1;
                return key;
            }
            while (self.pos < self.buf.len) : (self.pos += 1) {
                if (self.buf[self.pos] == '"') {
                    const key = self.buf[start..self.pos];
                    self.pos += 1;
                    return key;
                }
            }
            return "";
        }

        fn parseStringOwned(self: *Self) []u8 {
            if (self.pos >= self.buf.len or self.buf[self.pos] != '"') return self.alloc.alloc(u8, 0) catch @panic("oom");
            self.pos += 1;
            const first_rel = if (comptime neon) simd.scanJsonStringNeon(self.buf[self.pos..]) else simd.scanJsonStringA0(self.buf[self.pos..]);
            // Fast zero-escape copy path
            if (self.pos + first_rel < self.buf.len and self.buf[self.pos + first_rel] == '"') {
                const s = self.buf[self.pos .. self.pos + first_rel];
                self.pos += first_rel + 1;
                return self.alloc.dupe(u8, s) catch @panic("oom");
            }
            var out: std.ArrayList(u8) = .empty;
            out.ensureTotalCapacity(self.alloc, first_rel + 32) catch @panic("oom");
            if (first_rel > 0) {
                out.appendSlice(self.alloc, self.buf[self.pos .. self.pos + first_rel]) catch @panic("oom");
                self.pos += first_rel;
            }
            while (self.pos < self.buf.len) {
                const rel = if (comptime neon) simd.scanJsonStringNeon(self.buf[self.pos..]) else simd.scanJsonStringA0(self.buf[self.pos..]);
                if (rel > 0) {
                    out.appendSlice(self.alloc, self.buf[self.pos .. self.pos + rel]) catch @panic("oom");
                    self.pos += rel;
                }
                if (self.pos >= self.buf.len) break;
                const ch = self.buf[self.pos];
                self.pos += 1;
                if (ch == '"') return out.items;
                if (ch == '\\' and self.pos < self.buf.len) {
                    const esc = self.buf[self.pos];
                    self.pos += 1;
                    switch (esc) {
                        '"' => out.append(self.alloc, '"') catch @panic("oom"),
                        '\\' => out.append(self.alloc, '\\') catch @panic("oom"),
                        '/' => out.append(self.alloc, '/') catch @panic("oom"),
                        'b' => out.append(self.alloc, 0x08) catch @panic("oom"),
                        'f' => out.append(self.alloc, 0x0c) catch @panic("oom"),
                        'n' => out.append(self.alloc, '\n') catch @panic("oom"),
                        'r' => out.append(self.alloc, '\r') catch @panic("oom"),
                        't' => out.append(self.alloc, '\t') catch @panic("oom"),
                        'u' => {
                            var cp: u32 = 0;
                            var k: usize = 0;
                            while (k < 4 and self.pos < self.buf.len) : (k += 1) {
                                cp = (cp << 4) | hexVal(self.buf[self.pos]);
                                self.pos += 1;
                            }
                            if (cp <= 0x7F) {
                                out.append(self.alloc, @truncate(cp)) catch @panic("oom");
                            } else if (cp <= 0x7FF) {
                                out.append(self.alloc, @truncate(0xC0 | (cp >> 6))) catch @panic("oom");
                                out.append(self.alloc, @truncate(0x80 | (cp & 0x3F))) catch @panic("oom");
                            } else {
                                out.append(self.alloc, @truncate(0xE0 | (cp >> 12))) catch @panic("oom");
                                out.append(self.alloc, @truncate(0x80 | ((cp >> 6) & 0x3F))) catch @panic("oom");
                                out.append(self.alloc, @truncate(0x80 | (cp & 0x3F))) catch @panic("oom");
                            }
                        },
                        else => out.append(self.alloc, esc) catch @panic("oom"),
                    }
                }
            }
            return out.items;
        }

        fn parseI64(self: *Self) i64 {
            var neg = false;
            if (self.pos < self.buf.len and self.buf[self.pos] == '-') {
                neg = true;
                self.pos += 1;
            }
            var v: i64 = 0;
            while (self.pos < self.buf.len and self.buf[self.pos] >= '0' and self.buf[self.pos] <= '9') {
                v = v * 10 + @as(i64, self.buf[self.pos] - '0');
                self.pos += 1;
            }
            return if (neg) -v else v;
        }

        fn parseBool(self: *Self) bool {
            if (self.pos + 4 <= self.buf.len and std.mem.eql(u8, self.buf[self.pos .. self.pos + 4], "true")) {
                self.pos += 4;
                return true;
            }
            if (self.pos + 5 <= self.buf.len and std.mem.eql(u8, self.buf[self.pos .. self.pos + 5], "false")) {
                self.pos += 5;
                return false;
            }
            return false;
        }

        fn parseMsg(self: *Self) JsonMsg {
            var m = JsonMsg{};
            var parts: std.ArrayList(JsonPart) = .empty;
            parts.ensureTotalCapacity(self.alloc, 20) catch @panic("oom");
            self.skipWs();
            if (self.pos >= self.buf.len or self.buf[self.pos] != '{') return m;
            self.pos += 1;
            while (self.pos < self.buf.len) {
                self.skipWs();
                if (self.pos < self.buf.len and self.buf[self.pos] == '}') {
                    self.pos += 1;
                    break;
                }
                const key = self.parseStringKey();
                self.skipWs();
                if (self.pos < self.buf.len and self.buf[self.pos] == ':') self.pos += 1;
                self.skipWs();
                if (std.mem.eql(u8, key, "id")) {
                    m.id = self.parseStringOwned();
                } else if (std.mem.eql(u8, key, "role")) {
                    m.role = self.parseStringOwned();
                } else if (std.mem.eql(u8, key, "content")) {
                    if (self.pos < self.buf.len and self.buf[self.pos] == '[') self.pos += 1;
                    while (self.pos < self.buf.len) {
                        self.skipWs();
                        if (self.pos < self.buf.len and self.buf[self.pos] == ']') {
                            self.pos += 1;
                            break;
                        }
                        var part = JsonPart{};
                        if (self.pos < self.buf.len and self.buf[self.pos] == '{') self.pos += 1;
                        while (self.pos < self.buf.len) {
                            self.skipWs();
                            if (self.pos < self.buf.len and self.buf[self.pos] == '}') {
                                self.pos += 1;
                                break;
                            }
                            const pk = self.parseStringKey();
                            self.skipWs();
                            if (self.pos < self.buf.len and self.buf[self.pos] == ':') self.pos += 1;
                            self.skipWs();
                            if (std.mem.eql(u8, pk, "type")) {
                                part.type = self.parseStringOwned();
                            } else if (std.mem.eql(u8, pk, "text")) {
                                part.text = self.parseStringOwned();
                            }
                            self.skipWs();
                            if (self.pos < self.buf.len and self.buf[self.pos] == ',') self.pos += 1;
                        }
                        parts.append(self.alloc, part) catch @panic("oom");
                        self.skipWs();
                        if (self.pos < self.buf.len and self.buf[self.pos] == ',') self.pos += 1;
                    }
                } else if (std.mem.eql(u8, key, "meta")) {
                    if (self.pos < self.buf.len and self.buf[self.pos] == '{') self.pos += 1;
                    while (self.pos < self.buf.len) {
                        self.skipWs();
                        if (self.pos < self.buf.len and self.buf[self.pos] == '}') {
                            self.pos += 1;
                            break;
                        }
                        const mk = self.parseStringKey();
                        self.skipWs();
                        if (self.pos < self.buf.len and self.buf[self.pos] == ':') self.pos += 1;
                        self.skipWs();
                        if (std.mem.eql(u8, mk, "ok")) {
                            m.meta_ok = self.parseBool();
                        } else if (std.mem.eql(u8, mk, "seq")) {
                            m.meta_seq = self.parseI64();
                        } else if (std.mem.eql(u8, mk, "score")) {
                            m.meta_score = self.parseI64();
                        }
                        self.skipWs();
                        if (self.pos < self.buf.len and self.buf[self.pos] == ',') self.pos += 1;
                    }
                }
                self.skipWs();
                if (self.pos < self.buf.len and self.buf[self.pos] == ',') self.pos += 1;
            }
            m.content = parts.items;
            return m;
        }
    };
}

pub const JsonRtResult = struct {
    checksum: u64 = FNV_OFFSET,
    encoded_bytes: u64 = 0,
    elapsed_ms: f64 = 0,
};

pub fn runJsonRt(comptime step: Step, base_alloc: std.mem.Allocator) JsonRtResult {
    var res = JsonRtResult{};
    var tpl_arena = std.heap.ArenaAllocator.init(base_alloc);
    defer tpl_arena.deinit();
    const ta = tpl_arena.allocator();

    var parts: [20]JsonPart = undefined;
    for (0..20) |i| {
        const text = std.fmt.allocPrint(
            ta,
            "hello world chunk {d} payload with\n\t\"quoted\" and \\slash\\ text",
            .{i + 1},
        ) catch @panic("oom");
        parts[i] = .{ .type = "text", .text = text };
    }
    var tpl = JsonMsg{
        .id = "msg_hillclimb_0001",
        .role = "assistant",
        .content = &parts,
        .meta_ok = true,
        .meta_seq = 0,
        .meta_score = 425,
    };

    const neon = comptime step.hasNeon();
    const mem_opt = comptime step.hasMemOpt();

    var enc_scratch: std.ArrayList(u8) = .empty;
    defer enc_scratch.deinit(base_alloc);
    if (comptime mem_opt) enc_scratch.ensureTotalCapacity(base_alloc, 4096) catch @panic("oom");

    var dec_arena = std.heap.ArenaAllocator.init(base_alloc);
    defer dec_arena.deinit();

    const t0 = nowNs();
    for (0..2000) |iter| {
        tpl.meta_seq = @intCast(iter);
        if (comptime mem_opt) {
            encodeMsg(step, base_alloc, &enc_scratch, &tpl);
            res.encoded_bytes += enc_scratch.items.len;
            _ = dec_arena.reset(.retain_capacity);
            var dec = JsonDecoder(neon){ .buf = enc_scratch.items, .alloc = dec_arena.allocator() };
            const got = dec.parseMsg();
            res.checksum = fnvU64(res.checksum, @intCast(got.content.len));
            res.checksum = fnvU64(res.checksum, @intCast(got.meta_seq));
            res.checksum = fnvU64(res.checksum, @intCast(got.meta_score));
            res.checksum = fnvU64(res.checksum, if (got.meta_ok) 1 else 0);
            res.checksum = fnvBytes(res.checksum, got.id);
            res.checksum = fnvBytes(res.checksum, got.content[iter % 20].text);
        } else {
            // A0 & A1: fresh per-iteration encode buffer + per-iteration decode heap allocations
            var enc_buf: std.ArrayList(u8) = .empty;
            enc_buf.ensureTotalCapacity(base_alloc, 1536) catch @panic("oom");
            defer enc_buf.deinit(base_alloc);
            encodeMsg(step, base_alloc, &enc_buf, &tpl);
            res.encoded_bytes += enc_buf.items.len;

            var iter_arena = std.heap.ArenaAllocator.init(base_alloc);
            defer iter_arena.deinit();
            var dec = JsonDecoder(neon){ .buf = enc_buf.items, .alloc = iter_arena.allocator() };
            const got = dec.parseMsg();
            res.checksum = fnvU64(res.checksum, @intCast(got.content.len));
            res.checksum = fnvU64(res.checksum, @intCast(got.meta_seq));
            res.checksum = fnvU64(res.checksum, @intCast(got.meta_score));
            res.checksum = fnvU64(res.checksum, if (got.meta_ok) 1 else 0);
            res.checksum = fnvBytes(res.checksum, got.id);
            res.checksum = fnvBytes(res.checksum, got.content[iter % 20].text);
        }
    }
    const t1 = nowNs();
    res.elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    return res;
}

// ============================================================================
// Workload 3: Session Delta (400 appends + 25 incremental JSONL saves in RAM)
// ============================================================================

pub const SessionResult = struct {
    checksum: u64 = FNV_OFFSET,
    file_bytes: u64 = 0,
    keep_1500: u64 = 0,
    keep_4000: u64 = 0,
    elapsed_ms: f64 = 0,
};

inline fn calibrateTokens(len: usize) usize {
    if (len == 0) return 0;
    const pi = (len + 3) / 4;
    return (221 * pi + 199) / 200;
}

fn keepRecentByTokens(prefix: []const usize, target: usize) usize {
    if (prefix.len <= 1) return 0;
    const n = prefix.len - 1;
    const total = prefix[n];
    if (target >= total) return n;
    const threshold = total - target;
    var lo: usize = 0;
    var hi: usize = n;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (prefix[mid] < threshold) lo = mid + 1 else hi = mid;
    }
    const start = @min(lo + 1, n);
    return n - start + 1;
}

pub fn runSessionDelta(comptime step: Step, base_alloc: std.mem.Allocator, session_path: [*:0]const u8) SessionResult {
    var res = SessionResult{};
    const roles_tbl = [_][]const u8{ "user", "assistant", "tool-call", "tool-result" };
    _ = c.unlink(session_path);

    const neon = comptime step.hasNeon();
    const mem_opt = comptime step.hasMemOpt();

    const t0 = nowNs();
    var msg_arena = std.heap.ArenaAllocator.init(base_alloc);
    defer msg_arena.deinit();
    const str_alloc = if (comptime mem_opt) msg_arena.allocator() else base_alloc;

    var roles: [400][]const u8 = undefined;
    var texts: [400][]u8 = undefined;
    var prefix: [401]usize = undefined;
    prefix[0] = 0;
    var msg_count: usize = 0;
    var saved_idx: usize = 0;

    defer if (comptime !mem_opt) {
        for (texts[0..msg_count]) |t| base_alloc.free(t);
    };

    var chunk_scratch: std.ArrayList(u8) = .empty;
    defer chunk_scratch.deinit(base_alloc);
    if (comptime mem_opt) chunk_scratch.ensureTotalCapacity(base_alloc, 4096) catch @panic("oom");

    // In A2+, hold one open append fd across the 25 incremental flushes
    var persist_fd: c_int = -1;
    if (comptime mem_opt) {
        persist_fd = c.open(session_path, c.O_CREAT | c.O_WRONLY | c.O_TRUNC, @as(c_uint, 0o644));
        if (persist_fd < 0) @panic("open session failed");
    }
    defer if (persist_fd >= 0) {
        _ = c.close(persist_fd);
    };

    for (0..25) |save| {
        for (0..16) |j| {
            const idx = save * 16 + j;
            const role = roles_tbl[idx & 3];
            roles[msg_count] = role;
            var tbuf: [256]u8 = undefined;
            const text_slice = blk: {
                if (comptime neon) {
                    var p: usize = 0;
                    var nbuf: [24]u8 = undefined;
                    @memcpy(tbuf[p .. p + 5], "turn ");
                    p += 5;
                    // 3-digit zero-padded idx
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
                    break :blk tbuf[0..p];
                } else {
                    break :blk std.fmt.bufPrint(
                        &tbuf,
                        "turn {d:0>3} role={s} delta payload \"escaped\"\nline2 seq={d} tok_probe={d}",
                        .{ idx, role, idx * 17, (idx * 31) % 997 },
                    ) catch @panic("fmt");
                }
            };
            texts[msg_count] = str_alloc.dupe(u8, text_slice) catch @panic("oom");
            const est = calibrateTokens(texts[msg_count].len);
            prefix[msg_count + 1] = prefix[msg_count] + est;
            msg_count += 1;
        }

        chunk_scratch.clearRetainingCapacity();
        while (saved_idx < msg_count) : (saved_idx += 1) {
            chunk_scratch.appendSlice(base_alloc, "{\"seq\":") catch @panic("oom");
            appendI64(neon, base_alloc, &chunk_scratch, @intCast(saved_idx));
            chunk_scratch.appendSlice(base_alloc, ",\"role\":") catch @panic("oom");
            appendJsonEscaped(neon, base_alloc, &chunk_scratch, roles[saved_idx]);
            chunk_scratch.appendSlice(base_alloc, ",\"tokens\":") catch @panic("oom");
            appendI64(neon, base_alloc, &chunk_scratch, @intCast(prefix[saved_idx + 1] - prefix[saved_idx]));
            chunk_scratch.appendSlice(base_alloc, ",\"text\":") catch @panic("oom");
            appendJsonEscaped(neon, base_alloc, &chunk_scratch, texts[saved_idx]);
            chunk_scratch.appendSlice(base_alloc, "}\n") catch @panic("oom");
        }

        if (comptime mem_opt) {
            var written: usize = 0;
            while (written < chunk_scratch.items.len) {
                const w = c.write(persist_fd, chunk_scratch.items.ptr + written, chunk_scratch.items.len - written);
                if (w <= 0) @panic("write session failed");
                written += @intCast(w);
            }
        } else if (comptime neon) {
            const flags: c_int = if (save == 0) (c.O_CREAT | c.O_WRONLY | c.O_TRUNC) else (c.O_WRONLY | c.O_APPEND);
            const fd = c.open(session_path, flags, @as(c_uint, 0o644));
            if (fd < 0) @panic("open session failed");
            var written: usize = 0;
            while (written < chunk_scratch.items.len) {
                const w = c.write(fd, chunk_scratch.items.ptr + written, chunk_scratch.items.len - written);
                if (w <= 0) @panic("write session failed");
                written += @intCast(w);
            }
            _ = c.close(fd);
        } else {
            const fp = c.fopen(session_path, if (save == 0) "wb" else "ab") orelse @panic("fopen session failed");
            _ = c.fwrite(chunk_scratch.items.ptr, 1, chunk_scratch.items.len, fp);
            _ = c.fclose(fp);
        }
    }

    if (persist_fd >= 0) {
        _ = c.close(persist_fd);
        persist_fd = -1;
    }

    // Read back persisted JSONL and verify lines + FNV-1a checksum
    var lines: u64 = 0;
    if (comptime neon) {
        const rfd = c.open(session_path, c.O_RDONLY);
        if (rfd < 0) @panic("open session read failed");
        defer _ = c.close(rfd);
        var rbuf: [65536]u8 = undefined;
        while (true) {
            const rn = c.read(rfd, &rbuf, rbuf.len);
            if (rn <= 0) break;
            const n: usize = @intCast(rn);
            res.file_bytes += n;
            lines += simd.countNewlinesNeon(rbuf[0..n]);
            res.checksum = fnvBytes(res.checksum, rbuf[0..n]);
        }
    } else {
        const rfp = c.fopen(session_path, "rb") orelse @panic("fopen session read failed");
        defer _ = c.fclose(rfp);
        var rbuf: [8192]u8 = undefined;
        while (true) {
            const n = c.fread(&rbuf, 1, rbuf.len, rfp);
            if (n == 0) break;
            res.file_bytes += n;
            lines += simd.countNewlinesA0(rbuf[0..n]);
            res.checksum = fnvBytes(res.checksum, rbuf[0..n]);
        }
    }

    res.keep_1500 = keepRecentByTokens(&prefix, 1500);
    res.keep_4000 = keepRecentByTokens(&prefix, 4000);
    res.checksum = fnvU64(res.checksum, lines);
    res.checksum = fnvU64(res.checksum, res.keep_1500);
    res.checksum = fnvU64(res.checksum, res.keep_4000);
    const t1 = nowNs();
    _ = c.unlink(session_path);
    res.elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    return res;
}

// ============================================================================
// Workload 4: Fragmented SSE + JSON Decode (5 passes, 37..251B TCP chunks)
// ============================================================================

pub const SseResult = struct {
    checksum: u64 = FNV_OFFSET,
    delta_count: u64 = 0,
    done_count: u64 = 0,
    content_bytes: u64 = 0,
    tool_bytes: u64 = 0,
    total_tokens: u64 = 0,
    elapsed_ms: f64 = 0,
};

fn SseScanner(comptime neon: bool) type {
    return struct {
        const Self = @This();
        buf: []const u8,
        pos: usize = 0,

        inline fn skipWs(self: *Self) void {
            while (self.pos < self.buf.len) {
                const ch = self.buf[self.pos];
                if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') {
                    self.pos += 1;
                } else break;
            }
        }

        inline fn hexVal(ch: u8) u32 {
            if (ch >= '0' and ch <= '9') return ch - '0';
            if (ch >= 'a' and ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' and ch <= 'F') return ch - 'A' + 10;
            return 0;
        }

        inline fn emitUtf8(cp: u32, hash: *u64, count: *u64) void {
            if (cp <= 0x7F) {
                hash.* = fnvByte(hash.*, @truncate(cp));
                count.* += 1;
            } else if (cp <= 0x7FF) {
                hash.* = fnvByte(hash.*, @truncate(0xC0 | (cp >> 6)));
                hash.* = fnvByte(hash.*, @truncate(0x80 | (cp & 0x3F)));
                count.* += 2;
            } else {
                hash.* = fnvByte(hash.*, @truncate(0xE0 | (cp >> 12)));
                hash.* = fnvByte(hash.*, @truncate(0x80 | ((cp >> 6) & 0x3F)));
                hash.* = fnvByte(hash.*, @truncate(0x80 | (cp & 0x3F)));
                count.* += 3;
            }
        }

        fn parseString(self: *Self, comptime accumulate: bool, hash: *u64, count: *u64) []const u8 {
            if (self.pos >= self.buf.len or self.buf[self.pos] != '"') return "";
            self.pos += 1;
            const start = self.pos;
            while (self.pos < self.buf.len) {
                const rel = if (comptime neon) simd.scanJsonStringNeon(self.buf[self.pos..]) else simd.scanJsonStringA0(self.buf[self.pos..]);
                if (rel > 0) {
                    if (comptime accumulate) {
                        hash.* = fnvBytes(hash.*, self.buf[self.pos .. self.pos + rel]);
                        count.* += rel;
                    }
                    self.pos += rel;
                }
                if (self.pos >= self.buf.len) break;
                const ch = self.buf[self.pos];
                self.pos += 1;
                if (ch == '"') return self.buf[start .. self.pos - 1];
                if (ch == '\\' and self.pos < self.buf.len) {
                    const esc = self.buf[self.pos];
                    self.pos += 1;
                    var out_b: u8 = 0;
                    var single = true;
                    switch (esc) {
                        '"' => out_b = '"',
                        '\\' => out_b = '\\',
                        '/' => out_b = '/',
                        'b' => out_b = 0x08,
                        'f' => out_b = 0x0c,
                        'n' => out_b = '\n',
                        'r' => out_b = '\r',
                        't' => out_b = '\t',
                        'u' => {
                            single = false;
                            var cp: u32 = 0;
                            var k: usize = 0;
                            while (k < 4 and self.pos < self.buf.len) : (k += 1) {
                                cp = (cp << 4) | hexVal(self.buf[self.pos]);
                                self.pos += 1;
                            }
                            if (comptime accumulate) emitUtf8(cp, hash, count);
                        },
                        else => out_b = esc,
                    }
                    if (comptime accumulate) {
                        if (single) {
                            hash.* = fnvByte(hash.*, out_b);
                            count.* += 1;
                        }
                    }
                }
            }
            return "";
        }

        fn parseNumber(self: *Self) u64 {
            var neg = false;
            if (self.pos < self.buf.len and self.buf[self.pos] == '-') {
                neg = true;
                self.pos += 1;
            }
            var v: u64 = 0;
            while (self.pos < self.buf.len and self.buf[self.pos] >= '0' and self.buf[self.pos] <= '9') {
                v = v * 10 + @as(u64, self.buf[self.pos] - '0');
                self.pos += 1;
            }
            if (self.pos < self.buf.len and self.buf[self.pos] == '.') {
                self.pos += 1;
                while (self.pos < self.buf.len and self.buf[self.pos] >= '0' and self.buf[self.pos] <= '9') self.pos += 1;
            }
            if (self.pos < self.buf.len and (self.buf[self.pos] == 'e' or self.buf[self.pos] == 'E')) {
                self.pos += 1;
                if (self.pos < self.buf.len and (self.buf[self.pos] == '+' or self.buf[self.pos] == '-')) self.pos += 1;
                while (self.pos < self.buf.len and self.buf[self.pos] >= '0' and self.buf[self.pos] <= '9') self.pos += 1;
            }
            return if (neg) 0 else v;
        }

        fn parseValue(self: *Self, key: []const u8, st: *SseResult) void {
            self.skipWs();
            if (self.pos >= self.buf.len) return;
            const ch = self.buf[self.pos];
            if (ch == '{') {
                self.pos += 1;
                self.skipWs();
                if (self.pos < self.buf.len and self.buf[self.pos] == '}') {
                    self.pos += 1;
                    return;
                }
                while (self.pos < self.buf.len) {
                    self.skipWs();
                    var dh: u64 = 0;
                    var dc: u64 = 0;
                    const k = self.parseString(false, &dh, &dc);
                    self.skipWs();
                    if (self.pos < self.buf.len and self.buf[self.pos] == ':') self.pos += 1;
                    self.parseValue(k, st);
                    self.skipWs();
                    if (self.pos < self.buf.len and self.buf[self.pos] == ',') {
                        self.pos += 1;
                    } else {
                        if (self.pos < self.buf.len and self.buf[self.pos] == '}') self.pos += 1;
                        break;
                    }
                }
            } else if (ch == '[') {
                self.pos += 1;
                self.skipWs();
                if (self.pos < self.buf.len and self.buf[self.pos] == ']') {
                    self.pos += 1;
                    return;
                }
                while (self.pos < self.buf.len) {
                    self.parseValue("", st);
                    self.skipWs();
                    if (self.pos < self.buf.len and self.buf[self.pos] == ',') {
                        self.pos += 1;
                    } else {
                        if (self.pos < self.buf.len and self.buf[self.pos] == ']') self.pos += 1;
                        break;
                    }
                }
            } else if (ch == '"') {
                if (key.len == 7 and std.mem.eql(u8, key, "content")) {
                    var cnt: u64 = 0;
                    _ = self.parseString(true, &st.checksum, &cnt);
                    st.content_bytes += cnt;
                    st.delta_count += 1;
                } else if (key.len == 9 and std.mem.eql(u8, key, "arguments")) {
                    var cnt: u64 = 0;
                    _ = self.parseString(true, &st.checksum, &cnt);
                    st.tool_bytes += cnt;
                    st.delta_count += 1;
                } else if (key.len == 4 and std.mem.eql(u8, key, "name")) {
                    var cnt: u64 = 0;
                    _ = self.parseString(true, &st.checksum, &cnt);
                    st.tool_bytes += cnt;
                } else {
                    var dh: u64 = 0;
                    var dc: u64 = 0;
                    _ = self.parseString(false, &dh, &dc);
                }
            } else if (ch == '-' or (ch >= '0' and ch <= '9')) {
                const v = self.parseNumber();
                if (key.len == 12 and std.mem.eql(u8, key, "total_tokens")) {
                    st.total_tokens += v;
                }
            } else if (ch == 't' and self.pos + 4 <= self.buf.len) {
                self.pos += 4;
            } else if (ch == 'f' and self.pos + 5 <= self.buf.len) {
                self.pos += 5;
            } else if (ch == 'n' and self.pos + 4 <= self.buf.len) {
                self.pos += 4;
            } else {
                self.pos += 1;
            }
        }
    };
}

inline fn processSseLine(comptime neon: bool, line_in: []const u8, st: *SseResult) void {
    var line = line_in;
    if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
    if (line.len >= 5 and std.mem.eql(u8, line[0..5], "data:")) {
        var payload = line[5..];
        if (payload.len > 0 and payload[0] == ' ') payload = payload[1..];
        if (payload.len == 6 and std.mem.eql(u8, payload, "[DONE]")) {
            st.done_count += 1;
            st.checksum = fnvU64(st.checksum, 0xD04E);
        } else if (payload.len > 0) {
            var sc = SseScanner(neon){ .buf = payload };
            sc.parseValue("", st);
        }
    }
}

pub fn runSse(comptime step: Step, alloc: std.mem.Allocator, sse_path: [*:0]const u8) SseResult {
    const fd = c.open(sse_path, c.O_RDONLY);
    if (fd < 0) @panic("open sse failed");
    defer _ = c.close(fd);
    const sz = fileSizeFd(fd);
    const raw = alloc.alloc(u8, sz) catch @panic("oom");
    defer alloc.free(raw);
    var got: usize = 0;
    while (got < sz) {
        const n = c.read(fd, raw.ptr + got, sz - got);
        if (n <= 0) break;
        got += @intCast(n);
    }

    const neon = comptime step.hasNeon();
    const mem_opt = comptime step.hasMemOpt();
    var st = SseResult{};

    var line_arr: std.ArrayList(u8) = .empty;
    defer line_arr.deinit(alloc);
    if (comptime !mem_opt) line_arr.ensureTotalCapacity(alloc, 512) catch @panic("oom");

    var stack_line: [2048]u8 = undefined;
    var stack_len: usize = 0;

    const t0 = nowNs();
    for (0..5) |_| {
        var off: usize = 0;
        var chunk_idx: usize = 0;
        line_arr.clearRetainingCapacity();
        stack_len = 0;
        while (off < got) {
            const step_len: usize = 37 + ((chunk_idx * 73) % 215);
            const n = @min(step_len, got - off);
            const chunk = raw[off .. off + n];
            var pos: usize = 0;
            while (pos < n) {
                const sub = chunk[pos..n];
                const rel = if (comptime neon) simd.findByteNeon(sub, '\n') else simd.findByteA0(sub, '\n');
                if (rel < sub.len) {
                    if (comptime mem_opt) {
                        if (stack_len == 0) {
                            processSseLine(neon, sub[0..rel], &st);
                        } else {
                            @memcpy(stack_line[stack_len .. stack_len + rel], sub[0..rel]);
                            processSseLine(neon, stack_line[0 .. stack_len + rel], &st);
                            stack_len = 0;
                        }
                    } else {
                        if (line_arr.items.len == 0) {
                            processSseLine(neon, sub[0..rel], &st);
                        } else {
                            line_arr.appendSlice(alloc, sub[0..rel]) catch @panic("oom");
                            processSseLine(neon, line_arr.items, &st);
                            line_arr.clearRetainingCapacity();
                        }
                    }
                    pos += rel + 1;
                } else {
                    if (comptime mem_opt) {
                        @memcpy(stack_line[stack_len .. stack_len + sub.len], sub);
                        stack_len += sub.len;
                    } else {
                        line_arr.appendSlice(alloc, sub) catch @panic("oom");
                    }
                    pos = n;
                }
            }
            off += n;
            chunk_idx += 1;
        }
        if (comptime mem_opt) {
            if (stack_len > 0) {
                processSseLine(neon, stack_line[0..stack_len], &st);
                stack_len = 0;
            }
        } else {
            if (line_arr.items.len > 0) {
                processSseLine(neon, line_arr.items, &st);
                line_arr.clearRetainingCapacity();
            }
        }
    }
    const t1 = nowNs();
    st.checksum = fnvU64(st.checksum, st.delta_count);
    st.checksum = fnvU64(st.checksum, st.done_count);
    st.checksum = fnvU64(st.checksum, st.content_bytes);
    st.checksum = fnvU64(st.checksum, st.tool_bytes);
    st.checksum = fnvU64(st.checksum, st.total_tokens);
    st.elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    return st;
}

// ============================================================================
// Workload 5: Persistent CRDT/AVL (10k ops, 157 snapshots)
//   - A0/A1: c_allocator (musl mallocng)
//   - A2+  : std.heap.MemoryPool(AvlNode) slab + in-place rc==1 reuse
// ============================================================================

pub const TurnVal = struct {
    seq: i64,
    role: i32,
    tokens: i64,
    hash: u64,
};

pub const AvlNode = struct {
    rc: u32,
    height: i32,
    key: i64,
    val: TurnVal,
    left: ?*AvlNode,
    right: ?*AvlNode,
};

pub fn AvlCtx(comptime use_slab: bool) type {
    return struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        pool: if (use_slab) std.heap.MemoryPool(AvlNode) else void,
        live_nodes: i64 = 0,

        pub fn init(alloc: std.mem.Allocator) Self {
            if (comptime use_slab) {
                return .{
                    .allocator = alloc,
                    .pool = .empty,
                };
            } else {
                return .{
                    .allocator = alloc,
                    .pool = {},
                };
            }
        }

        pub fn deinit(self: *Self) void {
            if (comptime use_slab) {
                self.pool.deinit(self.allocator);
            }
        }

        inline fn allocNode(self: *Self) *AvlNode {
            self.live_nodes += 1;
            if (comptime use_slab) {
                return self.pool.create(self.allocator) catch @panic("oom");
            } else {
                return self.allocator.create(AvlNode) catch @panic("oom");
            }
        }

        inline fn freeNode(self: *Self, n: *AvlNode) void {
            self.live_nodes -= 1;
            if (comptime use_slab) {
                self.pool.destroy(n);
            } else {
                self.allocator.destroy(n);
            }
        }

        inline fn height(n: ?*const AvlNode) i32 {
            return if (n) |p| p.height else 0;
        }

        pub inline fn retain(n: ?*AvlNode) ?*AvlNode {
            if (n) |p| p.rc += 1;
            return n;
        }

        pub fn release(self: *Self, node_opt: ?*AvlNode) void {
            var cur = node_opt;
            while (cur) |n| {
                n.rc -= 1;
                if (n.rc != 0) return;
                const l = n.left;
                const r = n.right;
                self.freeNode(n);
                if (l != null) self.release(l);
                cur = r;
            }
        }

        inline fn makeNode(self: *Self, slot: ?*AvlNode, key: i64, val: TurnVal, l: ?*AvlNode, r: ?*AvlNode) *AvlNode {
            const n = slot orelse self.allocNode();
            const hl: i32 = height(l);
            const hr: i32 = height(r);
            n.* = .{
                .rc = 1,
                .height = @as(i32, 1) + @max(hl, hr),
                .key = key,
                .val = val,
                .left = l,
                .right = r,
            };
            return n;
        }

        const Unpacked = struct {
            key: i64,
            val: TurnVal,
            l: ?*AvlNode,
            r: ?*AvlNode,
            slot: ?*AvlNode,
        };

        inline fn unpackOwned(n: *AvlNode) Unpacked {
            if (n.rc == 1) {
                return .{ .key = n.key, .val = n.val, .l = n.left, .r = n.right, .slot = n };
            }
            _ = retain(n.left);
            _ = retain(n.right);
            n.rc -= 1;
            return .{ .key = n.key, .val = n.val, .l = n.left, .r = n.right, .slot = null };
        }

        fn balance(self: *Self, slot: ?*AvlNode, key: i64, val: TurnVal, l: ?*AvlNode, r: ?*AvlNode) *AvlNode {
            const bf = height(l) - height(r);
            if (bf > 1) {
                const lu = unpackOwned(l.?);
                if (height(lu.l) >= height(lu.r)) {
                    const nr = self.makeNode(slot, key, val, lu.r, r);
                    return self.makeNode(lu.slot, lu.key, lu.val, lu.l, nr);
                }
                const lru = unpackOwned(lu.r.?);
                const nl = self.makeNode(lu.slot, lu.key, lu.val, lu.l, lru.l);
                const nr = self.makeNode(slot, key, val, lru.r, r);
                return self.makeNode(lru.slot, lru.key, lru.val, nl, nr);
            }
            if (bf < -1) {
                const ru = unpackOwned(r.?);
                if (height(ru.r) >= height(ru.l)) {
                    const nl = self.makeNode(slot, key, val, l, ru.l);
                    return self.makeNode(ru.slot, ru.key, ru.val, nl, ru.r);
                }
                const rlu = unpackOwned(ru.l.?);
                const nl = self.makeNode(slot, key, val, l, rlu.l);
                const nr = self.makeNode(ru.slot, ru.key, ru.val, rlu.r, ru.r);
                return self.makeNode(rlu.slot, rlu.key, rlu.val, nl, nr);
            }
            return self.makeNode(slot, key, val, l, r);
        }

        pub fn insert(self: *Self, t_opt: ?*AvlNode, key: i64, val: TurnVal) *AvlNode {
            const t = t_opt orelse return self.makeNode(null, key, val, null, null);
            const u = unpackOwned(t);
            if (key < u.key) return self.balance(u.slot, u.key, u.val, self.insert(u.l, key, val), u.r);
            if (key > u.key) return self.balance(u.slot, u.key, u.val, u.l, self.insert(u.r, key, val));
            return self.makeNode(u.slot, key, val, u.l, u.r);
        }

        const PopMinRes = struct { key: i64, val: TurnVal, tree: ?*AvlNode };

        fn popMin(self: *Self, t: *AvlNode) PopMinRes {
            const u = unpackOwned(t);
            if (u.l == null) {
                if (u.slot) |s| self.freeNode(s);
                return .{ .key = u.key, .val = u.val, .tree = u.r };
            }
            const sub = self.popMin(u.l.?);
            return .{ .key = sub.key, .val = sub.val, .tree = self.balance(u.slot, u.key, u.val, sub.tree, u.r) };
        }

        pub fn delete(self: *Self, t_opt: ?*AvlNode, key: i64) ?*AvlNode {
            const t = t_opt orelse return null;
            const u = unpackOwned(t);
            if (key < u.key) return self.balance(u.slot, u.key, u.val, self.delete(u.l, key), u.r);
            if (key > u.key) return self.balance(u.slot, u.key, u.val, u.l, self.delete(u.r, key));
            if (u.l == null) {
                if (u.slot) |s| self.freeNode(s);
                return u.r;
            }
            if (u.r == null) {
                if (u.slot) |s| self.freeNode(s);
                return u.l;
            }
            const pm = self.popMin(u.r.?);
            return self.balance(u.slot, pm.key, pm.val, u.l, pm.tree);
        }

        pub fn lookup(t_opt: ?*const AvlNode, key: i64) u64 {
            var cur = t_opt;
            while (cur) |t| {
                if (key < t.key) {
                    cur = t.left;
                } else if (key > t.key) {
                    cur = t.right;
                } else {
                    return t.val.hash ^ @as(u64, @bitCast(t.val.tokens *% 31)) ^ @as(u64, @bitCast(t.val.seq));
                }
            }
            return 0;
        }

        pub fn foldInorder(t_opt: ?*const AvlNode, hash: *u64, count: *u64) void {
            const t = t_opt orelse return;
            foldInorder(t.left, hash, count);
            count.* += 1;
            hash.* = fnvU64(hash.*, @bitCast(t.key));
            hash.* = fnvU64(hash.*, @bitCast(t.val.seq));
            hash.* = fnvU64(hash.*, @bitCast(@as(i64, t.val.role)));
            hash.* = fnvU64(hash.*, @bitCast(t.val.tokens));
            hash.* = fnvU64(hash.*, t.val.hash);
            foldInorder(t.right, hash, count);
        }
    };
}

pub const AvlResult = struct {
    checksum: u64 = FNV_OFFSET,
    final_nodes: u64 = 0,
    history_nodes: u64 = 0,
    elapsed_ms: f64 = 0,
};

pub fn runAvl(comptime use_slab: bool, alloc: std.mem.Allocator) AvlResult {
    var res = AvlResult{};
    const STEPS: usize = 10000;
    const Ctx = AvlCtx(use_slab);
    var ctx = Ctx.init(alloc);
    defer ctx.deinit();

    var rng: u64 = 0xd1b54a32d192ed03;
    var root: ?*AvlNode = null;
    var snapshots: [160]?*AvlNode = undefined;
    var snap_len: usize = 0;
    var query_acc: u64 = FNV_OFFSET;
    var verify_acc: u64 = FNV_OFFSET;

    const t0 = nowNs();
    for (0..STEPS) |step_u| {
        const step: i64 = @intCast(step_u);
        const op = rngU32(&rng) % 100;
        if (op < 70) {
            const k: i64 = @intCast(rngU32(&rng) % 4096);
            const tok: i64 = 10 + @as(i64, @intCast(rngU32(&rng) % 500));
            const role: i32 = @intCast(@rem(step, 3));
            const h = fnvU64(fnvU64(FNV_OFFSET, @bitCast(step)), @bitCast(k * 131 + tok));
            root = ctx.insert(root, k, .{ .seq = step, .role = role, .tokens = tok, .hash = h });
        } else if (op < 85) {
            const k: i64 = @intCast(rngU32(&rng) % 4096);
            root = ctx.delete(root, k);
        } else {
            const k1: i64 = @intCast(rngU32(&rng) % 4096);
            const q = Ctx.lookup(root, k1);
            query_acc = fnvU64(query_acc, q);
            const k2: i64 = @rem(k1 + 17, 4096);
            const tok: i64 = 10 + @as(i64, @intCast(rngU32(&rng) % 500));
            root = ctx.insert(root, k2, .{ .seq = step, .role = @intCast(@rem(step, 3)), .tokens = tok, .hash = query_acc });
        }

        if ((step_u & 63) == 0) {
            snapshots[snap_len] = Ctx.retain(root);
            snap_len += 1;
        }
        if ((step_u % 500) == 0 and snap_len > 0) {
            const snap = snapshots[(step_u / 500) % snap_len];
            if (snap) |s| {
                verify_acc = fnvU64(verify_acc, @bitCast(s.key));
                verify_acc = fnvU64(verify_acc, @bitCast(@as(i64, s.height)));
                verify_acc = fnvU64(verify_acc, s.val.hash);
            } else {
                verify_acc = fnvU64(verify_acc, 0);
            }
        }
    }

    var root_hash: u64 = FNV_OFFSET;
    Ctx.foldInorder(root, &root_hash, &res.final_nodes);

    var history_hash: u64 = FNV_OFFSET;
    if (snap_len > 0) {
        Ctx.foldInorder(snapshots[0], &history_hash, &res.history_nodes);
        Ctx.foldInorder(snapshots[snap_len / 2], &history_hash, &res.history_nodes);
        Ctx.foldInorder(snapshots[snap_len - 1], &history_hash, &res.history_nodes);
    }

    ctx.release(root);
    for (snapshots[0..snap_len]) |s| ctx.release(s);
    const t1 = nowNs();

    if (ctx.live_nodes != 0) @panic("AVL leak detected");
    res.checksum = fnvU64(fnvU64(fnvU64(root_hash, history_hash), verify_acc), query_acc);
    res.elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    return res;
}

// ============================================================================
// CRC32 Hardware vs Software Micro-Audit (verifies crc32x/crc32b speedup)
// ============================================================================

pub const CrcResult = struct {
    crc: u32 = 0,
    bytes: u64 = 0,
    elapsed_ms: f64 = 0,
};

pub fn runCrcAudit(comptime hw: bool, alloc: std.mem.Allocator, lines_path: [*:0]const u8) CrcResult {
    const fd = c.open(lines_path, c.O_RDONLY);
    if (fd < 0) @panic("open crc file failed");
    defer _ = c.close(fd);
    const sz = fileSizeFd(fd);
    const buf = alloc.alloc(u8, sz) catch @panic("oom");
    defer alloc.free(buf);
    var got: usize = 0;
    while (got < sz) {
        const n = c.read(fd, buf.ptr + got, sz - got);
        if (n <= 0) break;
        got += @intCast(n);
    }

    var crc: u32 = 0;
    const t0 = nowNs();
    for (0..20) |_| {
        crc = if (comptime hw) simd.crc32Hw(crc, buf[0..got]) else simd.crc32Sw(crc, buf[0..got]);
    }
    const t1 = nowNs();
    return .{
        .crc = crc,
        .bytes = @as(u64, got) * 20,
        .elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6,
    };
}
