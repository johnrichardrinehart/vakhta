const std = @import("std");

const c = @cImport({
    @cInclude("errno.h");
    @cInclude("netdb.h");
    @cInclude("sys/socket.h");
    @cInclude("sys/time.h");
    @cInclude("unistd.h");
});

pub const ParsedUrl = struct {
    host: []const u8,
    port: []const u8,
    base_path: []const u8,
};

pub const HttpResponse = struct {
    status: u16,
    body: []u8,
};

pub const HttpError = error{
    InvalidUrl,
    ResolveFailed,
    ConnectFailed,
    WriteFailed,
    ReadFailed,
    MalformedResponse,
    OutOfMemory,
};

/// Parses `http://host[:port][/base_path]` or `http://[ipv6][:port][/base_path]`.
pub fn parseHttpUrl(url: []const u8) HttpError!ParsedUrl {
    const prefix = "http://";
    if (!std.mem.startsWith(u8, url, prefix)) return error.InvalidUrl;
    const rest = url[prefix.len..];
    if (rest.len == 0) return error.InvalidUrl;

    const slash_idx = std.mem.indexOfScalar(u8, rest, '/');
    const authority = if (slash_idx) |idx| rest[0..idx] else rest;
    const base_path_raw = if (slash_idx) |idx| rest[idx..] else "";
    const base_path = std.mem.trimEnd(u8, base_path_raw, "/");

    if (authority.len == 0) return error.InvalidUrl;

    if (authority[0] == '[') {
        const close_bracket = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidUrl;
        const host = authority[1..close_bracket];
        if (host.len == 0) return error.InvalidUrl;
        const after = authority[close_bracket + 1 ..];
        if (after.len == 0) {
            return .{ .host = host, .port = "80", .base_path = base_path };
        }
        if (after[0] != ':' or after.len == 1) return error.InvalidUrl;
        return .{ .host = host, .port = after[1..], .base_path = base_path };
    }

    if (std.mem.lastIndexOfScalar(u8, authority, ':')) |colon| {
        const host = authority[0..colon];
        const port = authority[colon + 1 ..];
        if (host.len == 0 or port.len == 0) return error.InvalidUrl;
        return .{ .host = host, .port = port, .base_path = base_path };
    }

    return .{ .host = authority, .port = "80", .base_path = base_path };
}

fn sendAll(fd: c_int, data: []const u8) HttpError!void {
    var sent: usize = 0;
    while (sent < data.len) {
        const n = c.write(fd, data.ptr + sent, data.len - sent);
        if (n < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            return error.WriteFailed;
        }
        if (n == 0) return error.WriteFailed;
        sent += @intCast(n);
    }
}

fn decodeChunked(alloc: std.mem.Allocator, raw: []const u8) HttpError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var pos: usize = 0;
    while (pos < raw.len) {
        const crlf = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse break;
        const size_line = raw[pos..crlf];
        const semi = std.mem.indexOfScalar(u8, size_line, ';') orelse size_line.len;
        const size_hex = std.mem.trim(u8, size_line[0..semi], " \t");
        const chunk_len = std.fmt.parseInt(usize, size_hex, 16) catch return error.MalformedResponse;
        pos = crlf + 2;
        if (chunk_len == 0) break;
        if (pos + chunk_len > raw.len) return error.MalformedResponse;
        out.appendSlice(alloc, raw[pos .. pos + chunk_len]) catch return error.OutOfMemory;
        pos += chunk_len;
        if (pos + 2 <= raw.len and raw[pos] == '\r' and raw[pos + 1] == '\n') {
            pos += 2;
        }
    }
    return out.toOwnedSlice(alloc) catch return error.OutOfMemory;
}

/// Sends an HTTP/1.1 JSON POST over a POSIX TCP socket and returns status + decoded body.
pub fn postJson(
    arena: std.mem.Allocator,
    base_url: []const u8,
    path: []const u8,
    json_body: []const u8,
) HttpError!HttpResponse {
    const parsed = try parseHttpUrl(base_url);
    const host_z = arena.dupeZ(u8, parsed.host) catch return error.OutOfMemory;
    const port_z = arena.dupeZ(u8, parsed.port) catch return error.OutOfMemory;

    var hints = std.mem.zeroes(c.struct_addrinfo);
    hints.ai_family = c.AF_UNSPEC;
    hints.ai_socktype = c.SOCK_STREAM;

    var res: ?*c.struct_addrinfo = null;
    if (c.getaddrinfo(host_z.ptr, port_z.ptr, &hints, &res) != 0 or res == null) {
        return error.ResolveFailed;
    }
    defer c.freeaddrinfo(res);

    var sock: c_int = -1;
    var cur = res;
    while (cur) |ai| : (cur = ai.ai_next) {
        const fd = c.socket(ai.ai_family, ai.ai_socktype | c.SOCK_CLOEXEC, ai.ai_protocol);
        if (fd < 0) continue;

        var tv = c.struct_timeval{ .tv_sec = 10, .tv_usec = 0 };
        _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_RCVTIMEO, &tv, @sizeOf(c.struct_timeval));
        _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_SNDTIMEO, &tv, @sizeOf(c.struct_timeval));

        if (c.connect(fd, ai.ai_addr, ai.ai_addrlen) == 0) {
            sock = fd;
            break;
        }
        _ = c.close(fd);
    }
    if (sock < 0) return error.ConnectFailed;
    defer _ = c.close(sock);

    var req_buf: std.ArrayList(u8) = .empty;
    var req_head_buf: [512]u8 = undefined;
    const head = std.fmt.bufPrint(
        &req_head_buf,
        "POST {s}{s} HTTP/1.1\r\nHost: {s}:{s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ parsed.base_path, path, parsed.host, parsed.port, json_body.len },
    ) catch return error.InvalidUrl;
    req_buf.appendSlice(arena, head) catch return error.OutOfMemory;
    req_buf.appendSlice(arena, json_body) catch return error.OutOfMemory;

    try sendAll(sock, req_buf.items);

    var resp_buf: std.ArrayList(u8) = .empty;
    var tmp: [4096]u8 = undefined;
    while (true) {
        const n = c.read(sock, &tmp, tmp.len);
        if (n > 0) {
            resp_buf.appendSlice(arena, tmp[0..@intCast(n)]) catch return error.OutOfMemory;
            continue;
        }
        if (n == 0) break;
        if (std.c._errno().* == c.EINTR) continue;
        return error.ReadFailed;
    }

    const raw = resp_buf.items;
    const header_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.MalformedResponse;
    const header_block = raw[0..header_end];
    const body_raw = raw[header_end + 4 ..];

    const first_crlf = std.mem.indexOf(u8, header_block, "\r\n") orelse header_block.len;
    const status_line = header_block[0..first_crlf];
    const sp1 = std.mem.indexOfScalar(u8, status_line, ' ') orelse return error.MalformedResponse;
    const after_sp1 = status_line[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, after_sp1, ' ') orelse after_sp1.len;
    const status_code = std.fmt.parseInt(u16, after_sp1[0..sp2], 10) catch return error.MalformedResponse;

    var is_chunked = false;
    var lines = std.mem.splitSequence(u8, header_block[first_crlf..], "\r\n");
    while (lines.next()) |hdr| {
        if (hdr.len == 0) continue;
        if (std.ascii.startsWithIgnoreCase(hdr, "transfer-encoding:")) {
            if (std.ascii.indexOfIgnoreCase(hdr, "chunked") != null) {
                is_chunked = true;
            }
        }
    }

    const body = if (is_chunked)
        try decodeChunked(arena, body_raw)
    else
        arena.dupe(u8, body_raw) catch return error.OutOfMemory;

    return .{
        .status = status_code,
        .body = body,
    };
}
