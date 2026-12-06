const std = @import("std");
const simd = @import("simd.zig");

/// Appends `s` as a JSON quoted string using SIMD fast-path scanning.
pub fn appendJsonString(alloc: std.mem.Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    try out.append(alloc, '"');
    var start: usize = 0;
    while (start < s.len) {
        const rel = simd.scanJsonString(s[start..]);
        if (rel > 0) try out.appendSlice(alloc, s[start .. start + rel]);
        const i = start + rel;
        if (i >= s.len) break;
        const ch = s[i];
        switch (ch) {
            '"' => try out.appendSlice(alloc, "\\\""),
            '\\' => try out.appendSlice(alloc, "\\\\"),
            0x08 => try out.appendSlice(alloc, "\\b"),
            0x0c => try out.appendSlice(alloc, "\\f"),
            '\n' => try out.appendSlice(alloc, "\\n"),
            '\r' => try out.appendSlice(alloc, "\\r"),
            '\t' => try out.appendSlice(alloc, "\\t"),
            else => {
                const hex = "0123456789abcdef";
                const ubuf = [6]u8{ '\\', 'u', '0', '0', hex[ch >> 4], hex[ch & 0x0f] };
                try out.appendSlice(alloc, &ubuf);
            },
        }
        start = i + 1;
    }
    try out.append(alloc, '"');
}

pub fn appendI64(alloc: std.mem.Allocator, out: *std.ArrayList(u8), value: i64) !void {
    var buf: [24]u8 = undefined;
    try out.appendSlice(alloc, simd.formatI64Fast(&buf, value));
}

pub fn appendU64(alloc: std.mem.Allocator, out: *std.ArrayList(u8), value: u64) !void {
    var buf: [24]u8 = undefined;
    try out.appendSlice(alloc, simd.formatU64Fast(&buf, value));
}

pub fn appendBool(alloc: std.mem.Allocator, out: *std.ArrayList(u8), value: bool) !void {
    try out.appendSlice(alloc, if (value) "true" else "false");
}

/// Appends a raw `std.json.Value` serialized back to JSON.
pub fn appendJsonValue(alloc: std.mem.Allocator, out: *std.ArrayList(u8), val: std.json.Value) !void {
    switch (val) {
        .null => try out.appendSlice(alloc, "null"),
        .bool => |b| try appendBool(alloc, out, b),
        .integer => |v| try appendI64(alloc, out, v),
        .float => |f| {
            var buf: [64]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{f}) catch "0";
            try out.appendSlice(alloc, s);
        },
        .number_string => |s| try out.appendSlice(alloc, s),
        .string => |s| try appendJsonString(alloc, out, s),
        .array => |arr| {
            try out.append(alloc, '[');
            for (arr.items, 0..) |item, idx| {
                if (idx > 0) try out.append(alloc, ',');
                try appendJsonValue(alloc, out, item);
            }
            try out.append(alloc, ']');
        },
        .object => |obj| {
            try out.append(alloc, '{');
            var it = obj.iterator();
            var first = true;
            while (it.next()) |entry| {
                if (!first) try out.append(alloc, ',');
                first = false;
                try appendJsonString(alloc, out, entry.key_ptr.*);
                try out.append(alloc, ':');
                try appendJsonValue(alloc, out, entry.value_ptr.*);
            }
            try out.append(alloc, '}');
        },
    }
}
