const std = @import("std");
const builtin = @import("builtin");

pub const is_aarch64 = builtin.cpu.arch == .aarch64;

const crc32_table: [256]u32 = blk: {
    @setEvalBranchQuota(10000);
    var t: [256]u32 = undefined;
    for (0..256) |i| {
        var c: u32 = @intCast(i);
        for (0..8) |_| {
            c = if ((c & 1) != 0) (c >> 1) ^ 0xedb88320 else (c >> 1);
        }
        t[i] = c;
    }
    break :blk t;
};

fn countNewlinesPortable(slice: []const u8) usize {
    const Vec = @Vector(16, u8);
    const v_nl: Vec = @splat('\n');
    var count: usize = 0;
    var i: usize = 0;
    while (i + 16 <= slice.len) {
        const chunk: Vec = slice[i..][0..16].*;
        const mask: u16 = @bitCast(chunk == v_nl);
        count += @popCount(mask);
        i += 16;
    }
    while (i < slice.len) : (i += 1) {
        if (slice[i] == '\n') count += 1;
    }
    return count;
}

fn findBytePortable(slice: []const u8, needle: u8) usize {
    const Vec = @Vector(16, u8);
    const v_target: Vec = @splat(needle);
    var i: usize = 0;
    while (i + 16 <= slice.len) {
        const chunk: Vec = slice[i..][0..16].*;
        const eq = chunk == v_target;
        if (@reduce(.Or, eq)) {
            const mask: u16 = @bitCast(eq);
            return i + @ctz(mask);
        }
        i += 16;
    }
    while (i < slice.len) : (i += 1) {
        if (slice[i] == needle) return i;
    }
    return slice.len;
}

fn scanJsonStringPortable(slice: []const u8) usize {
    const Vec = @Vector(16, u8);
    const v_quote: Vec = @splat('"');
    const v_bslash: Vec = @splat('\\');
    const v_ctrl: Vec = @splat(0x20);
    const v_del: Vec = @splat(0x7f);
    var i: usize = 0;
    while (i + 16 <= slice.len) {
        const chunk: Vec = slice[i..][0..16].*;
        const hit = (chunk == v_quote) | (chunk == v_bslash) | (chunk < v_ctrl) | (chunk == v_del);
        if (@reduce(.Or, hit)) {
            const mask: u16 = @bitCast(hit);
            return i + @ctz(mask);
        }
        i += 16;
    }
    while (i < slice.len) : (i += 1) {
        const ch = slice[i];
        if (ch < 0x20 or ch == '"' or ch == '\\' or ch == 0x7f) return i;
    }
    return slice.len;
}

pub fn crc32Sw(init: u32, data: []const u8) u32 {
    var crc = ~init;
    for (data) |b| {
        crc = (crc >> 8) ^ crc32_table[(crc ^ b) & 0xff];
    }
    return ~crc;
}

/// Counts newline bytes using AArch64 NEON 4x16B batch accumulators or portable 16B SIMD.
pub fn countNewlines(slice: []const u8) usize {
    if (comptime !is_aarch64) {
        return countNewlinesPortable(slice);
    }
    var count: usize = 0;
    var ptr = slice.ptr;
    var rem = slice.len;

    // Accumulate at most 63*4 = 252 vectors per u8 lane before horizontal reduction.
    while (rem >= 64) {
        const batch_bytes = @min(rem & ~@as(usize, 63), 63 * 64);
        const batch_end = ptr + batch_bytes;
        var batch_sum: u64 = 0;
        asm volatile (
            \\ dup v16.16b, %[nl:w]
            \\ movi v0.16b, #0
            \\ movi v1.16b, #0
            \\ movi v2.16b, #0
            \\ movi v3.16b, #0
            \\1:
            \\ ldp q4, q5, [%[p]], #32
            \\ ldp q6, q7, [%[p]], #32
            \\ cmeq v4.16b, v4.16b, v16.16b
            \\ cmeq v5.16b, v5.16b, v16.16b
            \\ cmeq v6.16b, v6.16b, v16.16b
            \\ cmeq v7.16b, v7.16b, v16.16b
            \\ sub v0.16b, v0.16b, v4.16b
            \\ sub v1.16b, v1.16b, v5.16b
            \\ sub v2.16b, v2.16b, v6.16b
            \\ sub v3.16b, v3.16b, v7.16b
            \\ cmp %[p], %[end]
            \\ b.lo 1b
            \\ add v0.16b, v0.16b, v1.16b
            \\ add v2.16b, v2.16b, v3.16b
            \\ add v0.16b, v0.16b, v2.16b
            \\ uaddlv h0, v0.16b
            \\ umov %[sum:w], v0.h[0]
            : [p] "+r" (ptr),
              [sum] "=&r" (batch_sum),
            : [end] "r" (batch_end),
              [nl] "r" (@as(u32, '\n')),
            : .{ .v0 = true, .v1 = true, .v2 = true, .v3 = true, .v4 = true, .v5 = true, .v6 = true, .v7 = true, .v16 = true, .nzcv = true, .memory = true });
        count += @intCast(batch_sum);
        rem -= batch_bytes;
    }

    if (rem >= 16) {
        const tail_bytes = rem & ~@as(usize, 15);
        const tail_end = ptr + tail_bytes;
        var tail_sum: u64 = 0;
        asm volatile (
            \\ dup v16.16b, %[nl:w]
            \\ movi v0.16b, #0
            \\1:
            \\ ldr q4, [%[p]], #16
            \\ cmeq v4.16b, v4.16b, v16.16b
            \\ sub v0.16b, v0.16b, v4.16b
            \\ cmp %[p], %[end]
            \\ b.lo 1b
            \\ uaddlv h0, v0.16b
            \\ umov %[sum:w], v0.h[0]
            : [p] "+r" (ptr),
              [sum] "=&r" (tail_sum),
            : [end] "r" (tail_end),
              [nl] "r" (@as(u32, '\n')),
            : .{ .v0 = true, .v4 = true, .v16 = true, .nzcv = true, .memory = true });
        count += @intCast(tail_sum);
        rem -= tail_bytes;
    }

    var j: usize = 0;
    while (j < rem) : (j += 1) {
        if (ptr[j] == '\n') count += 1;
    }
    return count;
}

/// Finds the first occurrence of `needle` using AArch64 NEON `shrn` nibble mask or portable SIMD.
pub inline fn findByte(slice: []const u8, needle: u8) usize {
    if (comptime !is_aarch64) {
        return findBytePortable(slice, needle);
    }
    const len = slice.len;
    if (len >= 16) {
        const start = slice.ptr;
        const vec_end = start + (len & ~@as(usize, 15));
        var ptr = start;
        var bits: u64 = 0;
        asm volatile (
            \\ dup v1.16b, %[needle:w]
            \\ mov %[bits], #0
            \\1:
            \\ ldr q0, [%[p]]
            \\ cmeq v0.16b, v0.16b, v1.16b
            \\ umaxv b2, v0.16b
            \\ umov w9, v2.b[0]
            \\ cbnz w9, 2f
            \\ add %[p], %[p], #16
            \\ cmp %[p], %[end]
            \\ b.lo 1b
            \\ b 3f
            \\2:
            \\ shrn v0.8b, v0.8h, #4
            \\ fmov %[bits], d0
            \\3:
            : [p] "+r" (ptr),
              [bits] "=&r" (bits),
            : [end] "r" (vec_end),
              [needle] "r" (@as(u32, needle)),
            : .{ .v0 = true, .v1 = true, .v2 = true, .x9 = true, .nzcv = true, .memory = true });
        if (bits != 0) {
            return (@intFromPtr(ptr) - @intFromPtr(start)) + (@ctz(bits) >> 2);
        }
    }
    var i: usize = len & ~@as(usize, 15);
    while (i < len) : (i += 1) {
        if (slice[i] == needle) return i;
    }
    return len;
}

/// Finds the first byte requiring JSON escaping: '"', '\\', 0x7f, or byte < 0x20.
pub inline fn scanJsonString(slice: []const u8) usize {
    if (comptime !is_aarch64) {
        return scanJsonStringPortable(slice);
    }
    const len = slice.len;
    if (len >= 16) {
        const start = slice.ptr;
        const vec_end = start + (len & ~@as(usize, 15));
        var ptr = start;
        var bits: u64 = 0;
        asm volatile (
            \\ movi v1.16b, #34
            \\ movi v2.16b, #92
            \\ movi v3.16b, #32
            \\ movi v8.16b, #127
            \\ mov %[bits], #0
            \\1:
            \\ ldr q0, [%[p]]
            \\ cmeq v4.16b, v0.16b, v1.16b
            \\ cmeq v5.16b, v0.16b, v2.16b
            \\ cmhi v6.16b, v3.16b, v0.16b
            \\ cmeq v7.16b, v0.16b, v8.16b
            \\ orr v4.16b, v4.16b, v5.16b
            \\ orr v6.16b, v6.16b, v7.16b
            \\ orr v0.16b, v4.16b, v6.16b
            \\ umaxv b7, v0.16b
            \\ umov w9, v7.b[0]
            \\ cbnz w9, 2f
            \\ add %[p], %[p], #16
            \\ cmp %[p], %[end]
            \\ b.lo 1b
            \\ b 3f
            \\2:
            \\ shrn v0.8b, v0.8h, #4
            \\ fmov %[bits], d0
            \\3:
            : [p] "+r" (ptr),
              [bits] "=&r" (bits),
            : [end] "r" (vec_end),
            : .{ .v0 = true, .v1 = true, .v2 = true, .v3 = true, .v4 = true, .v5 = true, .v6 = true, .v7 = true, .v8 = true, .x9 = true, .nzcv = true, .memory = true });
        if (bits != 0) {
            return (@intFromPtr(ptr) - @intFromPtr(start)) + (@ctz(bits) >> 2);
        }
    }
    var i: usize = len & ~@as(usize, 15);
    while (i < len) : (i += 1) {
        const ch = slice[i];
        if (ch < 0x20 or ch == '"' or ch == '\\' or ch == 0x7f) return i;
    }
    return len;
}

/// Computes IEEE CRC32 using AArch64 hardware `crc32x`/`crc32b` or table fallback.
pub fn crc32(init: u32, data: []const u8) u32 {
    if (comptime !is_aarch64) {
        return crc32Sw(init, data);
    }
    var crc: u32 = ~init;
    var ptr = data.ptr;
    var rem = data.len;
    while (rem >= 8) {
        const val = std.mem.readInt(u64, ptr[0..8], .little);
        crc = asm ("crc32x %[out:w], %[in:w], %[v:x]"
            : [out] "=r" (-> u32),
            : [in] "r" (crc),
              [v] "r" (val),
        );
        ptr += 8;
        rem -= 8;
    }
    while (rem > 0) : (rem -= 1) {
        const b: u32 = ptr[0];
        crc = asm ("crc32b %[out:w], %[in:w], %[v:w]"
            : [out] "=r" (-> u32),
            : [in] "r" (crc),
              [v] "r" (b),
        );
        ptr += 1;
    }
    return ~crc;
}

const digit_pairs =
    "00010203040506070809" ++
    "10111213141516171819" ++
    "20212223242526272829" ++
    "30313233343536373839" ++
    "40414243444546474849" ++
    "50515253545556575859" ++
    "60616263646566676869" ++
    "70717273747576777879" ++
    "80818283848586878889" ++
    "90919293949596979899";

pub inline fn formatU64Fast(buf: *[24]u8, value: u64) []const u8 {
    var pos: usize = 24;
    var v = value;
    while (v >= 100) {
        const idx: usize = @intCast((v % 100) * 2);
        v /= 100;
        pos -= 2;
        buf[pos] = digit_pairs[idx];
        buf[pos + 1] = digit_pairs[idx + 1];
    }
    if (v >= 10) {
        const idx: usize = @intCast(v * 2);
        pos -= 2;
        buf[pos] = digit_pairs[idx];
        buf[pos + 1] = digit_pairs[idx + 1];
    } else {
        pos -= 1;
        buf[pos] = @intCast('0' + v);
    }
    return buf[pos..24];
}

pub inline fn formatI64Fast(buf: *[24]u8, value: i64) []const u8 {
    if (value >= 0) return formatU64Fast(buf, @intCast(value));
    const mag: u64 = @intCast(-%value);
    const digits = formatU64Fast(buf, mag);
    const start = 24 - digits.len - 1;
    buf[start] = '-';
    return buf[start..24];
}

pub inline fn formatHexU32(buf: *[8]u8, value: u32) []const u8 {
    const hex = "0123456789abcdef";
    inline for (0..8) |i| {
        const shift: u5 = @intCast((7 - i) * 4);
        buf[i] = hex[(value >> shift) & 0xf];
    }
    return buf[0..8];
}
