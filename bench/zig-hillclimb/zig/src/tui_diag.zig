/// Optional compile-time diagnostic TUI extension (`-Dtui=true`).
/// Eliminated completely at comptime in production headless builds (`-Dtui=false`).
const std = @import("std");

pub const ROWS: usize = 40;
pub const COLS: usize = 120;
pub const CELLS: usize = ROWS * COLS;

pub const Cell = struct {
    ch: u32 = ' ',
    fg: u32 = 0x00e6f4ea,
    bg: u32 = 0x00050806,
    attr: u8 = 0,
    width: u8 = 1,
};

// Realistic Unicode East Asian Wide + combining character range table
// (representative of TUI width tables dropped in headless builds).
const Range = struct { lo: u32, hi: u32 };

const wide_ranges = [_]Range{
    .{ .lo = 0x1100, .hi = 0x115F }, .{ .lo = 0x2329, .hi = 0x232A },
    .{ .lo = 0x2E80, .hi = 0x303E }, .{ .lo = 0x3040, .hi = 0xA4CF },
    .{ .lo = 0xAC00, .hi = 0xD7A3 }, .{ .lo = 0xF900, .hi = 0xFAFF },
    .{ .lo = 0xFE10, .hi = 0xFE19 }, .{ .lo = 0xFE30, .hi = 0xFE6F },
    .{ .lo = 0xFF00, .hi = 0xFF60 }, .{ .lo = 0xFFE0, .hi = 0xFFE6 },
    .{ .lo = 0x1F300, .hi = 0x1F64F }, .{ .lo = 0x1F900, .hi = 0x1F9FF },
    .{ .lo = 0x20000, .hi = 0x2FFFD }, .{ .lo = 0x30000, .hi = 0x3FFFD },
};

const zero_width_ranges = [_]Range{
    .{ .lo = 0x0300, .hi = 0x036F }, .{ .lo = 0x0483, .hi = 0x0489 },
    .{ .lo = 0x0591, .hi = 0x05BD }, .{ .lo = 0x0610, .hi = 0x061A },
    .{ .lo = 0x064B, .hi = 0x065F }, .{ .lo = 0x0901, .hi = 0x0902 },
    .{ .lo = 0x093C, .hi = 0x093C }, .{ .lo = 0x0941, .hi = 0x0948 },
    .{ .lo = 0x094D, .hi = 0x094D }, .{ .lo = 0x1AB0, .hi = 0x1AFF },
    .{ .lo = 0x1DC0, .hi = 0x1DFF }, .{ .lo = 0x200B, .hi = 0x200F },
    .{ .lo = 0x20D0, .hi = 0x20FF }, .{ .lo = 0xFE00, .hi = 0xFE0F },
    .{ .lo = 0xFE20, .hi = 0xFE2F },
};

// Static 256-color xterm RGB palette + ANSI style lookup tables (compile-time TUI bloat)
const xterm_palette: [256]u32 = blk: {
    var p: [256]u32 = undefined;
    for (0..256) |i| {
        const r: u32 = @intCast((i * 73) & 0xff);
        const g: u32 = @intCast((i * 151) & 0xff);
        const b: u32 = @intCast((i * 199) & 0xff);
        p[i] = (r << 16) | (g << 8) | b;
    }
    break :blk p;
};

pub fn wcwidth(cp: u32) u8 {
    if (cp == 0) return 0;
    if (cp < 0x20 or (cp >= 0x7F and cp < 0xA0)) return 0;
    if (cp < 0x300) return 1;
    for (zero_width_ranges) |r| {
        if (cp >= r.lo and cp <= r.hi) return 0;
    }
    for (wide_ranges) |r| {
        if (cp >= r.lo and cp <= r.hi) return 2;
    }
    return 1;
}

pub const DiagnosticScreen = struct {
    front: [CELLS]Cell = [_]Cell{.{}} ** CELLS,
    back: [CELLS]Cell = [_]Cell{.{}} ** CELLS,
    out_buf: [262144]u8 = undefined,
    scrollback: [64 * COLS]u8 = [_]u8{' '} ** (64 * COLS),

    pub fn renderDiffFrame(self: *DiagnosticScreen, frame_idx: u32) usize {
        var out_len: usize = 0;
        var cur_fg: u32 = 0xffffffff;
        var cur_bg: u32 = 0xffffffff;
        var cur_r: usize = 999;
        var cur_c: usize = 999;

        const base_r = @as(usize, frame_idx % ROWS);
        for (0..COLS) |ci| {
            const idx = base_r * COLS + ci;
            const ch: u32 = 'A' + ((frame_idx + @as(u32, @intCast(ci))) % 26);
            self.back[idx] = .{
                .ch = ch,
                .fg = xterm_palette[(frame_idx + @as(u32, @intCast(ci))) & 255],
                .bg = xterm_palette[(frame_idx * 3 + @as(u32, @intCast(ci))) & 255],
                .attr = @truncate(frame_idx & 7),
                .width = wcwidth(ch),
            };
            self.scrollback[(frame_idx % 64) * COLS + ci] = @truncate(ch);
        }

        for (0..ROWS) |ri| {
            for (0..COLS) |ci| {
                const idx = ri * COLS + ci;
                const b = self.back[idx];
                const f = self.front[idx];
                if (b.ch == f.ch and b.fg == f.fg and b.bg == f.bg and b.attr == f.attr) continue;
                self.front[idx] = b;

                if (ri != cur_r or ci != cur_c) {
                    const s = std.fmt.bufPrint(self.out_buf[out_len..], "\x1b[{d};{d}H", .{ ri + 1, ci + 1 }) catch break;
                    out_len += s.len;
                }
                if (b.fg != cur_fg or b.bg != cur_bg) {
                    const s = std.fmt.bufPrint(
                        self.out_buf[out_len..],
                        "\x1b[38;2;{d};{d};{d};48;2;{d};{d};{d}m",
                        .{
                            (b.fg >> 16) & 0xff, (b.fg >> 8) & 0xff, b.fg & 0xff,
                            (b.bg >> 16) & 0xff, (b.bg >> 8) & 0xff, b.bg & 0xff,
                        },
                    ) catch break;
                    out_len += s.len;
                    cur_fg = b.fg;
                    cur_bg = b.bg;
                }
                if (out_len < self.out_buf.len) {
                    self.out_buf[out_len] = @truncate(b.ch);
                    out_len += 1;
                }
                cur_r = ri;
                cur_c = ci + 1;
            }
        }
        return out_len;
    }
};

pub fn runTuiDiag(frames: u32) u64 {
    const screen = std.heap.c_allocator.create(DiagnosticScreen) catch @panic("oom");
    defer std.heap.c_allocator.destroy(screen);
    screen.* = .{};
    var total: u64 = 0;
    for (0..frames) |f| {
        total += screen.renderDiffFrame(@intCast(f));
    }
    return total;
}
