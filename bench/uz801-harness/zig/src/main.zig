const std = @import("std");

const c = @cImport({
    @cInclude("stdio.h");
    @cInclude("stdlib.h");
    @cInclude("string.h");
    @cInclude("time.h");
    @cInclude("sys/resource.h");
});

const FNV_OFFSET: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

inline fn fnvByte(h: u64, b: u8) u64 {
    return (h ^ @as(u64, b)) *% FNV_PRIME;
}

inline fn fnvU64(h: u64, v: u64) u64 {
    return (h ^ v) *% FNV_PRIME;
}

inline fn rngU32(state: *u64) u32 {
    state.* = state.* *% 6364136223846793005 +% 1442695040888963407;
    return @truncate(state.* >> 32);
}

const Timespec = extern struct {
    tv_sec: i64,
    tv_nsec: i64,
};

const Timeval = extern struct {
    tv_sec: i64,
    tv_usec: i64,
};

extern "c" fn clock_gettime(clk_id: c_int, tp: *Timespec) c_int;

fn nowNs() u64 {
    var ts: Timespec = .{ .tv_sec = 0, .tv_nsec = 0 };
    _ = clock_gettime(1, &ts); // CLOCK_MONOTONIC = 1 on Linux
    return @as(u64, @intCast(ts.tv_sec)) * 1_000_000_000 + @as(u64, @intCast(ts.tv_nsec));
}

fn readVmHwmKib() c_long {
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

const RUsage = extern struct {
    ru_utime: Timeval,
    ru_stime: Timeval,
    ru_maxrss: c_long,
    ru_ixrss: c_long,
    ru_idrss: c_long,
    ru_isrss: c_long,
    ru_minflt: c_long,
    ru_majflt: c_long,
    ru_nswap: c_long,
    ru_inblock: c_long,
    ru_oublock: c_long,
    ru_msgsnd: c_long,
    ru_msgrcv: c_long,
    ru_nsignals: c_long,
    ru_nvcsw: c_long,
    ru_nivcsw: c_long,
    _pad: [16]c_long,
};

extern "c" fn getrusage(who: c_int, usage: *RUsage) c_int;

fn readRuMaxRssKib() c_long {
    var ru: RUsage = std.mem.zeroes(RUsage);
    if (getrusage(0, &ru) != 0) return -1;
    return ru.ru_maxrss;
}

// ============================================================================
// W2: SSE / JSON Delta Parser
// ============================================================================

const W2Stats = struct {
    checksum: u64 = FNV_OFFSET,
    delta_count: u64 = 0,
    done_count: u64 = 0,
    content_bytes: u64 = 0,
    tool_bytes: u64 = 0,
    prompt_tokens: u64 = 0,
    completion_tokens: u64 = 0,
    total_tokens: u64 = 0,
};

const JsonScanner = struct {
    buf: []const u8,
    pos: usize,

    fn skipWs(self: *JsonScanner) void {
        while (self.pos < self.buf.len) {
            const ch = self.buf[self.pos];
            if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn hexVal(ch: u8) u32 {
        if (ch >= '0' and ch <= '9') return ch - '0';
        if (ch >= 'a' and ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' and ch <= 'F') return ch - 'A' + 10;
        return 0;
    }

    fn emitUtf8(cp: u32, hash: *u64, count: *u64) void {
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

    fn parseString(self: *JsonScanner, comptime accumulate: bool, hash: *u64, count: *u64) []const u8 {
        if (self.pos >= self.buf.len or self.buf[self.pos] != '"') return "";
        self.pos += 1;
        const start = self.pos;
        while (self.pos < self.buf.len) {
            const ch = self.buf[self.pos];
            self.pos += 1;
            if (ch == '"') {
                return self.buf[start .. self.pos - 1];
            }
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
                    'f' => out_b = 0x0C,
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
                        if (accumulate) emitUtf8(cp, hash, count);
                    },
                    else => out_b = esc,
                }
                if (accumulate and single) {
                    hash.* = fnvByte(hash.*, out_b);
                    count.* += 1;
                }
            } else {
                if (accumulate) {
                    hash.* = fnvByte(hash.*, ch);
                    count.* += 1;
                }
            }
        }
        return "";
    }

    fn parseNumber(self: *JsonScanner) u64 {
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
            while (self.pos < self.buf.len and self.buf[self.pos] >= '0' and self.buf[self.pos] <= '9') {
                self.pos += 1;
            }
        }
        if (self.pos < self.buf.len and (self.buf[self.pos] == 'e' or self.buf[self.pos] == 'E')) {
            self.pos += 1;
            if (self.pos < self.buf.len and (self.buf[self.pos] == '+' or self.buf[self.pos] == '-')) {
                self.pos += 1;
            }
            while (self.pos < self.buf.len and self.buf[self.pos] >= '0' and self.buf[self.pos] <= '9') {
                self.pos += 1;
            }
        }
        return if (neg) 0 else v;
    }

    fn parseValue(self: *JsonScanner, key: []const u8, st: *W2Stats) void {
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
                var dummy_h: u64 = 0;
                var dummy_c: u64 = 0;
                const k = self.parseString(false, &dummy_h, &dummy_c);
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
            if (std.mem.eql(u8, key, "content")) {
                var cnt: u64 = 0;
                _ = self.parseString(true, &st.checksum, &cnt);
                st.content_bytes += cnt;
                st.delta_count += 1;
            } else if (std.mem.eql(u8, key, "arguments")) {
                var cnt: u64 = 0;
                _ = self.parseString(true, &st.checksum, &cnt);
                st.tool_bytes += cnt;
                st.delta_count += 1;
            } else if (std.mem.eql(u8, key, "name")) {
                var cnt: u64 = 0;
                _ = self.parseString(true, &st.checksum, &cnt);
                st.tool_bytes += cnt;
            } else {
                var dummy_h: u64 = 0;
                var dummy_c: u64 = 0;
                _ = self.parseString(false, &dummy_h, &dummy_c);
            }
        } else if (ch == '-' or (ch >= '0' and ch <= '9')) {
            const v = self.parseNumber();
            if (std.mem.eql(u8, key, "prompt_tokens")) {
                st.prompt_tokens += v;
            } else if (std.mem.eql(u8, key, "completion_tokens")) {
                st.completion_tokens += v;
            } else if (std.mem.eql(u8, key, "total_tokens")) {
                st.total_tokens += v;
            }
        } else if (ch == 't' and self.buf.len - self.pos >= 4) {
            self.pos += 4;
        } else if (ch == 'f' and self.buf.len - self.pos >= 5) {
            self.pos += 5;
        } else if (ch == 'n' and self.buf.len - self.pos >= 4) {
            self.pos += 4;
        } else {
            self.pos += 1;
        }
    }
};

fn runW2Once(buf: []const u8) W2Stats {
    var st = W2Stats{};
    var pos: usize = 0;
    while (pos < buf.len) {
        var nl = pos;
        while (nl < buf.len and buf[nl] != '\n') : (nl += 1) {}
        var line_end = nl;
        if (line_end > pos and buf[line_end - 1] == '\r') line_end -= 1;
        const line = buf[pos..line_end];
        pos = if (nl < buf.len) nl + 1 else buf.len;

        if (line.len == 0 or line[0] == ':') continue;
        if (std.mem.startsWith(u8, line, "data: ")) {
            const payload = line[6..];
            if (std.mem.eql(u8, payload, "[DONE]")) {
                st.done_count += 1;
                continue;
            }
            var sc = JsonScanner{ .buf = payload, .pos = 0 };
            sc.parseValue("", &st);
        }
    }
    return st;
}

fn finalizeW2Hash(st: W2Stats) u64 {
    var h = st.checksum;
    h = fnvU64(h, st.delta_count);
    h = fnvU64(h, st.done_count);
    h = fnvU64(h, st.content_bytes);
    h = fnvU64(h, st.tool_bytes);
    h = fnvU64(h, st.prompt_tokens);
    h = fnvU64(h, st.completion_tokens);
    h = fnvU64(h, st.total_tokens);
    return h;
}

fn benchW2(allocator: std.mem.Allocator, sse_path: [*:0]const u8, iters: usize) u8 {
    const fp = c.fopen(sse_path, "rb") orelse {
        _ = c.fprintf(c.stderr, "W2 error: cannot open %s\n", sse_path);
        return 1;
    };
    _ = c.fseek(fp, 0, c.SEEK_END);
    const sz_l = c.ftell(fp);
    _ = c.fseek(fp, 0, c.SEEK_SET);
    const sz: usize = @intCast(sz_l);
    const data = allocator.alloc(u8, sz) catch return 1;
    defer allocator.free(data);
    if (sz > 0 and c.fread(data.ptr, 1, sz, fp) != sz) {
        _ = c.fclose(fp);
        return 1;
    }
    _ = c.fclose(fp);

    const iter_ns = allocator.alloc(u64, iters) catch return 1;
    defer allocator.free(iter_ns);
    var first_hash: u64 = 0;
    var last_st = W2Stats{};

    const total_t0 = nowNs();
    for (0..iters) |i| {
        const t0 = nowNs();
        const st = runW2Once(data);
        const t1 = nowNs();
        iter_ns[i] = t1 - t0;
        const h = finalizeW2Hash(st);
        if (i == 0) {
            first_hash = h;
        } else if (h != first_hash) {
            _ = c.fprintf(c.stderr, "W2 mismatch on iter %zu\n", i);
            return 1;
        }
        last_st = st;
    }
    const total_t1 = nowNs();

    var min_ns: u64 = iter_ns[0];
    for (iter_ns) |d| {
        if (d < min_ns) min_ns = d;
    }
    const total_ms = @as(f64, @floatFromInt(total_t1 - total_t0)) / 1e6;
    const avg_ms = total_ms / @as(f64, @floatFromInt(iters));
    const mib_s = (@as(f64, @floatFromInt(data.len * iters)) / (1024.0 * 1024.0)) / (total_ms / 1000.0);

    _ = c.printf(
        "W2 lang=zig iters=%zu bytes=%zu total_ms=%.3f avg_ms=%.3f min_ms=%.3f mib_s=%.2f " ++
            "deltas=%llu done=%llu content_bytes=%llu tool_bytes=%llu prompt_tok=%llu comp_tok=%llu " ++
            "total_tok=%llu checksum=%016llx vmhwm_kib=%ld rumaxrss_kib=%ld\n",
        iters,
        data.len,
        total_ms,
        avg_ms,
        @as(f64, @floatFromInt(min_ns)) / 1e6,
        mib_s,
        @as(c_ulonglong, last_st.delta_count),
        @as(c_ulonglong, last_st.done_count),
        @as(c_ulonglong, last_st.content_bytes),
        @as(c_ulonglong, last_st.tool_bytes),
        @as(c_ulonglong, last_st.prompt_tokens),
        @as(c_ulonglong, last_st.completion_tokens),
        @as(c_ulonglong, last_st.total_tokens),
        @as(c_ulonglong, first_hash),
        readVmHwmKib(),
        readRuMaxRssKib(),
    );
    return 0;
}

// ============================================================================
// W3: TUI 120x40 Cell-Grid Diff & ANSI Renderer
// ============================================================================

const COLS: usize = 120;
const ROWS: usize = 40;
const CELLS: usize = COLS * ROWS;
const FRAMES: usize = 1000;

const FG_PALETTE = [6]u32{ 0xe6e6e6, 0x61afef, 0x98c379, 0xe5c07b, 0xc678dd, 0x56b6c2 };
const BG_PALETTE = [2]u32{ 0x101014, 0x1e222a };

const Cell = struct {
    lo: u32,
    hi: u32,

    inline fn eql(a: Cell, b: Cell) bool {
        return a.lo == b.lo and a.hi == b.hi;
    }
};

inline fn makeCell(ch: u32, fg: u32, bg: u32, attr: u32) Cell {
    return .{
        .lo = (fg << 8) | (ch & 0xFF),
        .hi = (bg << 8) | (attr & 0xFF),
    };
}

const ByteBuf = struct {
    ptr: [*]u8,
    len: usize,
    cap: usize,

    inline fn push(self: *ByteBuf, b: u8) void {
        self.ptr[self.len] = b;
        self.len += 1;
    }

    inline fn pushSlice(self: *ByteBuf, s: []const u8) void {
        @memcpy(self.ptr[self.len .. self.len + s.len], s);
        self.len += s.len;
    }

    inline fn pushDec(self: *ByteBuf, v: u32) void {
        if (v >= 100) {
            const q = v / 100;
            const r = v % 100;
            self.push(@truncate('0' + q));
            self.push(@truncate('0' + (r / 10)));
            self.push(@truncate('0' + (r % 10)));
        } else if (v >= 10) {
            self.push(@truncate('0' + (v / 10)));
            self.push(@truncate('0' + (v % 10)));
        } else {
            self.push(@truncate('0' + v));
        }
    }
};

fn benchW3(allocator: std.mem.Allocator) u8 {
    const init_cell = makeCell(32, 0xcccccc, BG_PALETTE[0], 0);
    const prev = allocator.alloc(Cell, CELLS) catch return 1;
    defer allocator.free(prev);
    const curr = allocator.alloc(Cell, CELLS) catch return 1;
    defer allocator.free(curr);
    @memset(prev, init_cell);
    @memset(curr, init_cell);

    const out_storage = allocator.alloc(u8, 262144) catch return 1;
    defer allocator.free(out_storage);

    var rng: u64 = 0x9e3779b97f4a7c15;
    var checksum: u64 = FNV_OFFSET;
    var total_bytes: u64 = 0;
    var total_dirty: u64 = 0;

    const status_prefix = "PSI UZ801 FRAME ";
    const tok_label = " TOK ";
    const spinner = "-\\|/";
    const header_prefix = "SESSION ";

    const t0 = nowNs();
    for (0..FRAMES) |f| {
        if ((f & 3) == 0) {
            for (2..31) |r| {
                const dst = curr[r * COLS + 2 .. r * COLS + 118];
                const src = curr[(r + 1) * COLS + 2 .. (r + 1) * COLS + 118];
                @memcpy(dst, src);
            }
            for (2..118) |col| {
                const rv = rngU32(&rng);
                const ch: u32 = if ((col % 7) == 0) 32 else 33 + (rv % 90);
                const span_id: u32 = @intCast(((col + f) / 24) & 3);
                const fg = FG_PALETTE[((col / 19) + f) % 6];
                const attr: u32 = if (span_id == 0) 1 else if (span_id == 2) 4 else 0;
                curr[31 * COLS + col] = makeCell(ch, fg, BG_PALETTE[0], attr);
            }
        } else {
            const start_c = 2 + ((f * 17) % 90);
            const count: usize = 12 + @as(usize, rngU32(&rng) % 25);
            const end_c = @min(start_c + count, 118);
            for (start_c..end_c) |col| {
                const ch: u32 = 33 + (rngU32(&rng) % 90);
                const fg = FG_PALETTE[(f + col) % 6];
                const attr: u32 = if ((col % 5) == 0) 1 else 0;
                curr[31 * COLS + col] = makeCell(ch, fg, BG_PALETTE[0], attr);
            }
        }

        const tok = f * 13 + 7;
        for (0..COLS) |col| {
            var ch: u32 = 32;
            if (col < 16) {
                ch = status_prefix[col];
            } else if (col == 16) {
                ch = @intCast('0' + (f / 1000) % 10);
            } else if (col == 17) {
                ch = @intCast('0' + (f / 100) % 10);
            } else if (col == 18) {
                ch = @intCast('0' + (f / 10) % 10);
            } else if (col == 19) {
                ch = @intCast('0' + (f % 10));
            } else if (col >= 20 and col < 25) {
                ch = tok_label[col - 20];
            } else if (col == 25) {
                ch = @intCast('0' + (tok / 100000) % 10);
            } else if (col == 26) {
                ch = @intCast('0' + (tok / 10000) % 10);
            } else if (col == 27) {
                ch = @intCast('0' + (tok / 1000) % 10);
            } else if (col == 28) {
                ch = @intCast('0' + (tok / 100) % 10);
            } else if (col == 29) {
                ch = @intCast('0' + (tok / 10) % 10);
            } else if (col == 30) {
                ch = @intCast('0' + (tok % 10));
            } else if (col == 32) {
                ch = spinner[f & 3];
            }
            curr[39 * COLS + col] = makeCell(ch, FG_PALETTE[3], BG_PALETTE[1], 1);
        }

        if ((f % 10) == 0) {
            const s = f / 10;
            for (0..COLS) |col| {
                var ch: u32 = '-';
                if (col < 8) {
                    ch = header_prefix[col];
                } else if (col == 8) {
                    ch = @intCast('0' + (s / 1000) % 10);
                } else if (col == 9) {
                    ch = @intCast('0' + (s / 100) % 10);
                } else if (col == 10) {
                    ch = @intCast('0' + (s / 10) % 10);
                } else if (col == 11) {
                    ch = @intCast('0' + (s % 10));
                } else if (col == 12) {
                    ch = 32;
                }
                curr[col] = makeCell(ch, FG_PALETTE[5], BG_PALETTE[1], 2);
            }
        }

        var out = ByteBuf{ .ptr = out_storage.ptr, .len = 0, .cap = out_storage.len };
        var cur_r: isize = -1;
        var cur_c: isize = -1;
        var cur_fg: u32 = 0xFFFFFFFF;
        var cur_bg: u32 = 0xFFFFFFFF;
        var cur_attr: u32 = 0xFFFFFFFF;

        for (0..ROWS) |r| {
            const row_base = r * COLS;
            for (0..COLS) |col| {
                const idx = row_base + col;
                const nc = curr[idx];
                if (nc.eql(prev[idx])) continue;
                prev[idx] = nc;
                total_dirty += 1;

                const ri: isize = @intCast(r);
                const ci: isize = @intCast(col);
                if (cur_r != ri or cur_c != ci) {
                    out.push(0x1B);
                    out.push('[');
                    out.pushDec(@intCast(r + 1));
                    out.push(';');
                    out.pushDec(@intCast(col + 1));
                    out.push('H');
                }

                const ch = nc.lo & 0xFF;
                const fg = nc.lo >> 8;
                const attr = nc.hi & 0xFF;
                const bg = nc.hi >> 8;

                if (fg != cur_fg or bg != cur_bg or attr != cur_attr) {
                    out.pushSlice("\x1b[0");
                    if ((attr & 1) != 0) out.pushSlice(";1");
                    if ((attr & 4) != 0) out.pushSlice(";3");
                    if ((attr & 2) != 0) out.pushSlice(";4");
                    out.pushSlice(";38;2;");
                    out.pushDec((fg >> 16) & 0xFF);
                    out.push(';');
                    out.pushDec((fg >> 8) & 0xFF);
                    out.push(';');
                    out.pushDec(fg & 0xFF);
                    out.pushSlice(";48;2;");
                    out.pushDec((bg >> 16) & 0xFF);
                    out.push(';');
                    out.pushDec((bg >> 8) & 0xFF);
                    out.push(';');
                    out.pushDec(bg & 0xFF);
                    out.push('m');
                    cur_fg = fg;
                    cur_bg = bg;
                    cur_attr = attr;
                }

                out.push(@truncate(ch));
                cur_r = ri;
                cur_c = ci + 1;
            }
        }

        total_bytes += out.len;
        for (out_storage[0..out.len]) |b| {
            checksum = fnvByte(checksum, b);
        }
    }
    const t1 = nowNs();

    const total_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    const avg_ms = total_ms / @as(f64, @floatFromInt(FRAMES));
    const fps = @as(f64, @floatFromInt(FRAMES)) / (total_ms / 1000.0);

    _ = c.printf(
        "W3 lang=zig frames=%zu total_ms=%.3f avg_ms=%.4f fps=%.1f " ++
            "emitted_bytes=%llu dirty_cells=%llu checksum=%016llx vmhwm_kib=%ld rumaxrss_kib=%ld\n",
        FRAMES,
        total_ms,
        avg_ms,
        fps,
        @as(c_ulonglong, total_bytes),
        @as(c_ulonglong, total_dirty),
        @as(c_ulonglong, checksum),
        readVmHwmKib(),
        readRuMaxRssKib(),
    );
    return 0;
}

// ============================================================================
// W4: Persistent CRDT / Turn-Tree AVL Transitions (Intrusive RC + CoW Reuse)
// ============================================================================

const TurnVal = struct {
    seq: i64,
    role: i32,
    tokens: i64,
    hash: u64,
};

const AvlNode = struct {
    rc: u32,
    height: i32,
    key: i64,
    val: TurnVal,
    left: ?*AvlNode,
    right: ?*AvlNode,
};

const AvlCtx = struct {
    allocator: std.mem.Allocator,
    live_nodes: i64 = 0,

    inline fn height(n: ?*const AvlNode) i32 {
        return if (n) |p| p.height else 0;
    }

    inline fn retain(n: ?*AvlNode) ?*AvlNode {
        if (n) |p| p.rc += 1;
        return n;
    }

    fn release(self: *AvlCtx, node_opt: ?*AvlNode) void {
        var cur = node_opt;
        while (cur) |n| {
            n.rc -= 1;
            if (n.rc != 0) return;
            const l = n.left;
            const r = n.right;
            self.allocator.destroy(n);
            self.live_nodes -= 1;
            if (l != null) self.release(l);
            cur = r;
        }
    }

    inline fn makeNode(
        self: *AvlCtx,
        slot: ?*AvlNode,
        key: i64,
        val: TurnVal,
        l: ?*AvlNode,
        r: ?*AvlNode,
    ) *AvlNode {
        const n = slot orelse blk: {
            const p = self.allocator.create(AvlNode) catch @panic("oom");
            self.live_nodes += 1;
            break :blk p;
        };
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
            return .{
                .key = n.key,
                .val = n.val,
                .l = n.left,
                .r = n.right,
                .slot = n,
            };
        } else {
            _ = retain(n.left);
            _ = retain(n.right);
            n.rc -= 1;
            return .{
                .key = n.key,
                .val = n.val,
                .l = n.left,
                .r = n.right,
                .slot = null,
            };
        }
    }

    fn balance(
        self: *AvlCtx,
        slot: ?*AvlNode,
        key: i64,
        val: TurnVal,
        l: ?*AvlNode,
        r: ?*AvlNode,
    ) *AvlNode {
        const bf = height(l) - height(r);
        if (bf > 1) {
            const lu = unpackOwned(l.?);
            if (height(lu.l) >= height(lu.r)) {
                const new_r = self.makeNode(slot, key, val, lu.r, r);
                return self.makeNode(lu.slot, lu.key, lu.val, lu.l, new_r);
            } else {
                const lru = unpackOwned(lu.r.?);
                const new_l = self.makeNode(lu.slot, lu.key, lu.val, lu.l, lru.l);
                const new_r = self.makeNode(slot, key, val, lru.r, r);
                return self.makeNode(lru.slot, lru.key, lru.val, new_l, new_r);
            }
        }
        if (bf < -1) {
            const ru = unpackOwned(r.?);
            if (height(ru.r) >= height(ru.l)) {
                const new_l = self.makeNode(slot, key, val, l, ru.l);
                return self.makeNode(ru.slot, ru.key, ru.val, new_l, ru.r);
            } else {
                const rlu = unpackOwned(ru.l.?);
                const new_l = self.makeNode(slot, key, val, l, rlu.l);
                const new_r = self.makeNode(ru.slot, ru.key, ru.val, rlu.r, ru.r);
                return self.makeNode(rlu.slot, rlu.key, rlu.val, new_l, new_r);
            }
        }
        return self.makeNode(slot, key, val, l, r);
    }

    fn insert(self: *AvlCtx, t_opt: ?*AvlNode, key: i64, val: TurnVal) *AvlNode {
        const t = t_opt orelse return self.makeNode(null, key, val, null, null);
        const u = unpackOwned(t);
        if (key < u.key) {
            const nl = self.insert(u.l, key, val);
            return self.balance(u.slot, u.key, u.val, nl, u.r);
        }
        if (key > u.key) {
            const nr = self.insert(u.r, key, val);
            return self.balance(u.slot, u.key, u.val, u.l, nr);
        }
        return self.makeNode(u.slot, key, val, u.l, u.r);
    }

    const PopMinRes = struct {
        key: i64,
        val: TurnVal,
        tree: ?*AvlNode,
    };

    fn popMin(self: *AvlCtx, t: *AvlNode) PopMinRes {
        const u = unpackOwned(t);
        if (u.l == null) {
            if (u.slot) |s| {
                self.allocator.destroy(s);
                self.live_nodes -= 1;
            }
            return .{ .key = u.key, .val = u.val, .tree = u.r };
        }
        const sub = self.popMin(u.l.?);
        const nt = self.balance(u.slot, u.key, u.val, sub.tree, u.r);
        return .{ .key = sub.key, .val = sub.val, .tree = nt };
    }

    fn delete(self: *AvlCtx, t_opt: ?*AvlNode, key: i64) ?*AvlNode {
        const t = t_opt orelse return null;
        const u = unpackOwned(t);
        if (key < u.key) {
            const nl = self.delete(u.l, key);
            return self.balance(u.slot, u.key, u.val, nl, u.r);
        }
        if (key > u.key) {
            const nr = self.delete(u.r, key);
            return self.balance(u.slot, u.key, u.val, u.l, nr);
        }
        if (u.l == null) {
            if (u.slot) |s| {
                self.allocator.destroy(s);
                self.live_nodes -= 1;
            }
            return u.r;
        }
        if (u.r == null) {
            if (u.slot) |s| {
                self.allocator.destroy(s);
                self.live_nodes -= 1;
            }
            return u.l;
        }
        const pm = self.popMin(u.r.?);
        return self.balance(u.slot, pm.key, pm.val, u.l, pm.tree);
    }

    fn lookup(t_opt: ?*const AvlNode, key: i64) u64 {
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

    fn foldInorder(t_opt: ?*const AvlNode, hash: *u64, count: *u64) void {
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

fn benchW4(allocator: std.mem.Allocator) u8 {
    const STEPS: usize = 10000;
    var ctx = AvlCtx{ .allocator = allocator };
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
            const q = AvlCtx.lookup(root, k1);
            query_acc = fnvU64(query_acc, q);
            const k2: i64 = @rem(k1 + 17, 4096);
            const tok: i64 = 10 + @as(i64, @intCast(rngU32(&rng) % 500));
            root = ctx.insert(root, k2, .{ .seq = step, .role = @intCast(@rem(step, 3)), .tokens = tok, .hash = query_acc });
        }

        if ((step_u & 63) == 0) {
            snapshots[snap_len] = AvlCtx.retain(root);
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

    var final_hash: u64 = FNV_OFFSET;
    var final_count: u64 = 0;
    AvlCtx.foldInorder(root, &final_hash, &final_count);

    var history_hash: u64 = FNV_OFFSET;
    var history_nodes: u64 = 0;
    if (snap_len > 0) {
        AvlCtx.foldInorder(snapshots[0], &history_hash, &history_nodes);
        AvlCtx.foldInorder(snapshots[snap_len / 2], &history_hash, &history_nodes);
        AvlCtx.foldInorder(snapshots[snap_len - 1], &history_hash, &history_nodes);
    }

    ctx.release(root);
    for (snapshots[0..snap_len]) |s| ctx.release(s);
    const t1 = nowNs();

    if (ctx.live_nodes != 0) {
        _ = c.fprintf(c.stderr, "W4 leak detected: %lld live nodes\n", @as(c_longlong, ctx.live_nodes));
        return 1;
    }

    const total_ms = @as(f64, @floatFromInt(t1 - t0)) / 1e6;
    const ops_s = @as(f64, @floatFromInt(STEPS)) / (total_ms / 1000.0);

    _ = c.printf(
        "W4 lang=zig steps=%zu total_ms=%.3f ops_s=%.1f final_nodes=%llu snaps=%zu " ++
            "history_nodes=%llu root_checksum=%016llx history_checksum=%016llx " ++
            "verify_acc=%016llx query_acc=%016llx vmhwm_kib=%ld rumaxrss_kib=%ld\n",
        STEPS,
        total_ms,
        ops_s,
        @as(c_ulonglong, final_count),
        snap_len,
        @as(c_ulonglong, history_nodes),
        @as(c_ulonglong, final_hash),
        @as(c_ulonglong, history_hash),
        @as(c_ulonglong, verify_acc),
        @as(c_ulonglong, query_acc),
        readVmHwmKib(),
        readRuMaxRssKib(),
    );
    return 0;
}

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    var mode: []const u8 = "all";
    var sse_path: [*:0]const u8 = "/tmp/uz801-bench/sse_10k.txt";
    var iters: usize = 10;

    var i: usize = 1;
    const argc_u: usize = @intCast(argc);
    while (i < argc_u) : (i += 1) {
        const arg = std.mem.span(argv[i]);
        if (std.mem.eql(u8, arg, "--version")) {
            _ = c.puts("zig-uz801-bench 1.0.0");
            return 0;
        } else if (std.mem.eql(u8, arg, "--bench") and i + 1 < argc_u) {
            i += 1;
            mode = std.mem.span(argv[i]);
        } else if (std.mem.eql(u8, arg, "--sse") and i + 1 < argc_u) {
            i += 1;
            sse_path = argv[i];
        } else if (std.mem.eql(u8, arg, "--iters") and i + 1 < argc_u) {
            i += 1;
            iters = @intCast(c.atoi(argv[i]));
        }
    }

    const allocator = std.heap.c_allocator;

    if (std.mem.eql(u8, mode, "w2")) return benchW2(allocator, sse_path, iters);
    if (std.mem.eql(u8, mode, "w3")) return benchW3(allocator);
    if (std.mem.eql(u8, mode, "w4")) return benchW4(allocator);
    if (std.mem.eql(u8, mode, "all")) {
        if (benchW2(allocator, sse_path, iters) != 0) return 1;
        if (benchW3(allocator) != 0) return 1;
        if (benchW4(allocator) != 0) return 1;
        return 0;
    }
    _ = c.fprintf(c.stderr, "unknown mode\n");
    return 2;
}
