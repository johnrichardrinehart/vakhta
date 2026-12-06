const std = @import("std");
const simd = @import("simd.zig");
const json_util = @import("json_util.zig");
const http_client = @import("http_client.zig");

test "simd countNewlines, findByte, scanJsonString, and crc32" {
    const sample = "line0\nline1\nline2 with \"quotes\" and \\slash\nline3\n";
    try std.testing.expectEqual(@as(usize, 4), simd.countNewlines(sample));
    try std.testing.expectEqual(@as(usize, 5), simd.findByte(sample, '\n'));
    try std.testing.expectEqual(@as(usize, 5), simd.scanJsonString(sample));
    try std.testing.expectEqual(@as(u32, 0xcbf43926), simd.crc32(0, "123456789"));

    // Exercise >64-byte path as well.
    var long_buf: [256]u8 = [_]u8{'a'} ** 256;
    long_buf[17] = '\n';
    long_buf[100] = '\n';
    long_buf[250] = '\n';
    try std.testing.expectEqual(@as(usize, 3), simd.countNewlines(&long_buf));
    try std.testing.expectEqual(@as(usize, 17), simd.findByte(&long_buf, '\n'));
}

test "json_util string escaping and integer formatting" {
    const alloc = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);

    try json_util.appendJsonString(alloc, &out, "hi \"vakhta\"\n\t\\ok\x01");
    try std.testing.expectEqualStrings("\"hi \\\"vakhta\\\"\\n\\t\\\\ok\\u0001\"", out.items);

    out.clearRetainingCapacity();
    try json_util.appendI64(alloc, &out, -42091);
    try std.testing.expectEqualStrings("-42091", out.items);

    var hex_buf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("cbf43926", simd.formatHexU32(&hex_buf, 0xcbf43926));
}

test "http_client url parser" {
    const url1 = try http_client.parseHttpUrl("http://127.0.0.1:8080");
    try std.testing.expectEqualStrings("127.0.0.1", url1.host);
    try std.testing.expectEqualStrings("8080", url1.port);
    try std.testing.expectEqualStrings("", url1.base_path);

    const url2 = try http_client.parseHttpUrl("http://[::1]:9000/api/");
    try std.testing.expectEqualStrings("::1", url2.host);
    try std.testing.expectEqualStrings("9000", url2.port);
    try std.testing.expectEqualStrings("/api", url2.base_path);

    const url3 = try http_client.parseHttpUrl("http://localhost");
    try std.testing.expectEqualStrings("localhost", url3.host);
    try std.testing.expectEqualStrings("80", url3.port);

    try std.testing.expectError(error.InvalidUrl, http_client.parseHttpUrl("https://example.com"));
}
