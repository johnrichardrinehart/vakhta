const std = @import("std");
const build_options = @import("build_options");
const simd = @import("simd.zig");
const json_util = @import("json_util.zig");
const io_engine = @import("io_engine.zig");
const pty_mod = @import("pty.zig");
const http_client = @import("http_client.zig");

const c = @cImport({
    @cInclude("errno.h");
    @cInclude("fcntl.h");
    @cInclude("poll.h");
    @cInclude("signal.h");
    @cInclude("stdio.h");
    @cInclude("string.h");
    @cInclude("sys/epoll.h");
    @cInclude("sys/socket.h");
    @cInclude("sys/un.h");
    @cInclude("unistd.h");
});

pub const DaemonConfig = struct {
    sock_path: [:0]const u8,
    server_url: ?[]const u8 = null,
    session_id: ?[]const u8 = null,
    epoch: u64 = 1,
    session_log: ?[:0]const u8 = null,
};

const MAX_CLIENTS: usize = 64;
const MAX_CLIENT_INBUF: usize = 4 * 1024 * 1024;

const ClientConn = struct {
    fd: c_int = -1,
    in_buf: std.ArrayList(u8) = .empty,
};

const linux = std.os.linux;

fn setSigHandler(sig: linux.SIG, handler: ?*align(1) const fn (linux.SIG) callconv(.c) void) void {
    var sa = linux.Sigaction{
        .handler = .{ .handler = handler },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(sig, &sa, null);
}

var g_stop_requested: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

fn handleStopSignal(_: linux.SIG) callconv(.c) void {
    g_stop_requested.store(true, .release);
}

fn writeAllFd(fd: c_int, data: []const u8) bool {
    var sent: usize = 0;
    while (sent < data.len) {
        const n = c.write(fd, data.ptr + sent, data.len - sent);
        if (n > 0) {
            sent += @intCast(n);
            continue;
        }
        if (n < 0) {
            const err = std.c._errno().*;
            if (err == c.EINTR) continue;
            if (err == c.EAGAIN or err == c.EWOULDBLOCK) {
                var pfd = c.struct_pollfd{
                    .fd = fd,
                    .events = c.POLLOUT,
                    .revents = 0,
                };
                if (c.poll(&pfd, 1, 2000) <= 0) return false;
                continue;
            }
        }
        return false;
    }
    return true;
}

fn setNonBlocking(fd: c_int) void {
    const flags = c.fcntl(fd, c.F_GETFL, @as(c_int, 0));
    if (flags >= 0) {
        _ = c.fcntl(fd, c.F_SETFL, flags | c.O_NONBLOCK);
    }
}

fn getOptString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn getOptI64(obj: std.json.ObjectMap, key: []const u8, default_val: i64) i64 {
    const v = obj.get(key) orelse return default_val;
    return switch (v) {
        .integer => |n| n,
        else => default_val,
    };
}

fn getOptU64(obj: std.json.ObjectMap, key: []const u8, default_val: u64) u64 {
    const v = obj.get(key) orelse return default_val;
    return switch (v) {
        .integer => |n| if (n >= 0) @intCast(n) else default_val,
        else => default_val,
    };
}

fn appendErrorJson(alloc: std.mem.Allocator, out: *std.ArrayList(u8), op: []const u8, msg: []const u8, err_no: ?c_int) !void {
    try out.appendSlice(alloc, "{\"ok\":false,\"op\":");
    try json_util.appendJsonString(alloc, out, op);
    try out.appendSlice(alloc, ",\"error\":");
    try json_util.appendJsonString(alloc, out, msg);
    if (err_no) |e| {
        try out.appendSlice(alloc, ",\"errno\":");
        try json_util.appendI64(alloc, out, e);
    }
    try out.appendSlice(alloc, "}\n");
}

const DaemonState = struct {
    alloc: std.mem.Allocator,
    cfg: DaemonConfig,
    epfd: c_int,
    io_eng: io_engine.IoEngine,
    session_log: io_engine.SessionLog = .{},
    pty: pty_mod.PtySession = .{},
    pty_registered: bool = false,
    local_seq: u64 = 0,
    running: bool = true,
    req_arena: std.heap.ArenaAllocator,
    slice_buf: std.ArrayList(u8) = .empty,
    delta_buf: std.ArrayList(u8) = .empty,

    fn unregisterPtyEpoll(self: *DaemonState) void {
        if (self.pty_registered and self.pty.master_fd >= 0) {
            _ = c.epoll_ctl(self.epfd, c.EPOLL_CTL_DEL, self.pty.master_fd, null);
        }
        self.pty_registered = false;
    }

    fn registerPtyEpoll(self: *DaemonState) void {
        if (self.pty.master_fd >= 0 and !self.pty_registered) {
            var ev = c.struct_epoll_event{
                .events = c.EPOLLIN | c.EPOLLHUP | c.EPOLLERR,
                .data = .{ .fd = self.pty.master_fd },
            };
            if (c.epoll_ctl(self.epfd, c.EPOLL_CTL_ADD, self.pty.master_fd, &ev) == 0) {
                self.pty_registered = true;
            }
        }
    }

    fn handleRequest(self: *DaemonState, line: []const u8, out: *std.ArrayList(u8)) !void {
        _ = self.req_arena.reset(.retain_capacity);
        const arena = self.req_arena.allocator();

        const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{}) catch {
            try appendErrorJson(self.alloc, out, "parse", "invalid json request", null);
            return;
        };
        const obj = switch (parsed) {
            .object => |o| o,
            else => {
                try appendErrorJson(self.alloc, out, "parse", "request must be a json object", null);
                return;
            },
        };
        const op = getOptString(obj, "op") orelse {
            try appendErrorJson(self.alloc, out, "unknown", "missing op field", null);
            return;
        };

        if (std.mem.eql(u8, op, "ping")) {
            try out.appendSlice(self.alloc, "{\"ok\":true,\"op\":\"ping\",\"tui\":");
            try json_util.appendBool(self.alloc, out, build_options.enable_tui);
            try out.appendSlice(self.alloc, ",\"session\":");
            try json_util.appendJsonString(self.alloc, out, self.cfg.session_id orelse "");
            try out.appendSlice(self.alloc, ",\"epoch\":");
            try json_util.appendU64(self.alloc, out, self.cfg.epoch);
            try out.appendSlice(self.alloc, "}\n");
            return;
        }

        if (std.mem.eql(u8, op, "read_slice")) {
            const path = getOptString(obj, "path") orelse {
                try appendErrorJson(self.alloc, out, op, "missing path field", null);
                return;
            };
            const offset = getOptI64(obj, "offset", 0);
            const limit = getOptI64(obj, "limit", 200);
            const max_bytes: usize = @intCast(getOptU64(obj, "max_bytes", 65536));

            const path_z = arena.dupeZ(u8, path) catch {
                try appendErrorJson(self.alloc, out, op, "out of memory", null);
                return;
            };
            const res = self.io_eng.readFileSlice(self.alloc, path_z.ptr, offset, limit, max_bytes, &self.slice_buf) catch |err| {
                try appendErrorJson(self.alloc, out, op, @errorName(err), null);
                return;
            };

            var crc_hex: [8]u8 = undefined;
            const crc_str = simd.formatHexU32(&crc_hex, res.crc32);

            try out.appendSlice(self.alloc, "{\"ok\":true,\"op\":\"read_slice\",\"total_lines\":");
            try json_util.appendI64(self.alloc, out, res.total_lines);
            try out.appendSlice(self.alloc, ",\"truncated\":");
            try json_util.appendBool(self.alloc, out, res.truncated);
            try out.appendSlice(self.alloc, ",\"crc32\":");
            try json_util.appendJsonString(self.alloc, out, crc_str);
            try out.appendSlice(self.alloc, ",\"backend\":");
            try json_util.appendJsonString(self.alloc, out, res.backend.name());
            try out.appendSlice(self.alloc, ",\"content\":");
            try json_util.appendJsonString(self.alloc, out, self.slice_buf.items);
            try out.appendSlice(self.alloc, "}\n");
            return;
        }

        if (std.mem.eql(u8, op, "emit_delta")) {
            const kind = getOptString(obj, "kind") orelse "turn_digest";
            const summary = getOptString(obj, "summary") orelse "";
            const artifact_text = getOptString(obj, "artifact_text");
            const req_epoch = getOptU64(obj, "epoch", self.cfg.epoch);
            const payload_val = obj.get("payload");

            // Build exact vakhtad AppendDeltaReq JSON payload.
            self.delta_buf.clearRetainingCapacity();
            try self.delta_buf.appendSlice(self.alloc, "{\"epoch\":");
            try json_util.appendU64(self.alloc, &self.delta_buf, req_epoch);
            try self.delta_buf.appendSlice(self.alloc, ",\"kind\":");
            try json_util.appendJsonString(self.alloc, &self.delta_buf, kind);
            try self.delta_buf.appendSlice(self.alloc, ",\"summary\":");
            try json_util.appendJsonString(self.alloc, &self.delta_buf, summary);
            try self.delta_buf.appendSlice(self.alloc, ",\"artifact_text\":");
            if (artifact_text) |art| {
                try json_util.appendJsonString(self.alloc, &self.delta_buf, art);
            } else {
                try self.delta_buf.appendSlice(self.alloc, "null");
            }
            try self.delta_buf.appendSlice(self.alloc, ",\"payload\":");
            if (payload_val) |pv| {
                try json_util.appendJsonValue(self.alloc, &self.delta_buf, pv);
            } else {
                try self.delta_buf.appendSlice(self.alloc, "{}");
            }
            try self.delta_buf.append(self.alloc, '}');

            // Append NDJSON to local session log via POSIX write() if configured.
            if (self.session_log.fd >= 0) {
                try self.delta_buf.append(self.alloc, '\n');
                self.session_log.appendBytes(self.delta_buf.items) catch |err| {
                    try appendErrorJson(self.alloc, out, op, @errorName(err), null);
                    return;
                };
                self.delta_buf.items.len -= 1;
            }

            self.local_seq += 1;
            var forwarded = false;
            var http_status: u16 = 0;
            var seq: u64 = self.local_seq;
            var cas_digest: ?[]const u8 = null;
            var ok = true;

            if (self.cfg.server_url != null and self.cfg.session_id != null) {
                var path_buf: [512]u8 = undefined;
                const endpoint = std.fmt.bufPrint(&path_buf, "/v1/sessions/{s}/deltas", .{self.cfg.session_id.?}) catch {
                    try appendErrorJson(self.alloc, out, op, "session id too long", null);
                    return;
                };
                if (http_client.postJson(arena, self.cfg.server_url.?, endpoint, self.delta_buf.items)) |resp| {
                    forwarded = true;
                    http_status = resp.status;
                    ok = resp.status >= 200 and resp.status < 300;
                    if (std.json.parseFromSliceLeaky(std.json.Value, arena, resp.body, .{})) |body_val| {
                        if (body_val == .object) {
                            seq = getOptU64(body_val.object, "seq", seq);
                            cas_digest = getOptString(body_val.object, "cas_digest");
                        }
                    } else |_| {}
                } else |err| {
                    try appendErrorJson(self.alloc, out, op, @errorName(err), null);
                    return;
                }
            }

            try out.appendSlice(self.alloc, "{\"ok\":");
            try json_util.appendBool(self.alloc, out, ok);
            try out.appendSlice(self.alloc, ",\"op\":\"emit_delta\",\"forwarded\":");
            try json_util.appendBool(self.alloc, out, forwarded);
            try out.appendSlice(self.alloc, ",\"http_status\":");
            try json_util.appendU64(self.alloc, out, http_status);
            try out.appendSlice(self.alloc, ",\"seq\":");
            try json_util.appendU64(self.alloc, out, seq);
            if (cas_digest) |dg| {
                try out.appendSlice(self.alloc, ",\"cas_digest\":");
                try json_util.appendJsonString(self.alloc, out, dg);
            }
            try out.appendSlice(self.alloc, "}\n");
            return;
        }

        if (std.mem.eql(u8, op, "pty_open")) {
            const argv_val = obj.get("argv") orelse {
                try appendErrorJson(self.alloc, out, op, "missing argv field", null);
                return;
            };
            const arr = switch (argv_val) {
                .array => |a| a,
                else => {
                    try appendErrorJson(self.alloc, out, op, "argv must be an array of strings", null);
                    return;
                },
            };
            if (arr.items.len == 0) {
                try appendErrorJson(self.alloc, out, op, "argv must not be empty", null);
                return;
            }
            var argv_slices = arena.alloc([]const u8, arr.items.len) catch {
                try appendErrorJson(self.alloc, out, op, "out of memory", null);
                return;
            };
            for (arr.items, 0..) |item, idx| {
                argv_slices[idx] = switch (item) {
                    .string => |s| s,
                    else => {
                        try appendErrorJson(self.alloc, out, op, "argv items must be strings", null);
                        return;
                    },
                };
            }
            const rows: u16 = @intCast(@min(getOptU64(obj, "rows", 24), 65535));
            const cols: u16 = @intCast(@min(getOptU64(obj, "cols", 80), 65535));

            self.unregisterPtyEpoll();
            self.pty.open(arena, argv_slices, rows, cols) catch |err| {
                try appendErrorJson(self.alloc, out, op, @errorName(err), self.pty.last_errno);
                return;
            };
            self.registerPtyEpoll();

            try out.appendSlice(self.alloc, "{\"ok\":true,\"op\":\"pty_open\",\"pid\":");
            try json_util.appendI64(self.alloc, out, self.pty.child_pid);
            try out.appendSlice(self.alloc, ",\"pty_id\":");
            try json_util.appendU64(self.alloc, out, self.pty.pty_id);
            try out.appendSlice(self.alloc, "}\n");
            return;
        }

        if (std.mem.eql(u8, op, "pty_read")) {
            if (!self.pty.isOpen() and self.pty.read_buf.items.len == 0 and !self.pty.exited) {
                try appendErrorJson(self.alloc, out, op, "pty is not open", null);
                return;
            }
            const timeout_ms: i32 = @intCast(@min(getOptU64(obj, "timeout_ms", 200), 30000));
            self.pty.readWait(self.alloc, timeout_ms);
            if (self.pty.eof) {
                self.unregisterPtyEpoll();
            }

            try out.appendSlice(self.alloc, "{\"ok\":true,\"op\":\"pty_read\",\"data\":");
            try json_util.appendJsonString(self.alloc, out, self.pty.read_buf.items);
            self.pty.read_buf.clearRetainingCapacity();
            try out.appendSlice(self.alloc, ",\"eof\":");
            try json_util.appendBool(self.alloc, out, self.pty.eof);
            try out.appendSlice(self.alloc, ",\"exited\":");
            try json_util.appendBool(self.alloc, out, self.pty.exited);
            try out.appendSlice(self.alloc, ",\"exit_code\":");
            try json_util.appendI64(self.alloc, out, self.pty.exit_code);
            try out.appendSlice(self.alloc, "}\n");
            return;
        }

        if (std.mem.eql(u8, op, "pty_write")) {
            const data = getOptString(obj, "data") orelse {
                try appendErrorJson(self.alloc, out, op, "missing data field", null);
                return;
            };
            const written = self.pty.writeAll(data) catch |err| {
                try appendErrorJson(self.alloc, out, op, @errorName(err), null);
                return;
            };
            try out.appendSlice(self.alloc, "{\"ok\":true,\"op\":\"pty_write\",\"written\":");
            try json_util.appendU64(self.alloc, out, written);
            try out.appendSlice(self.alloc, "}\n");
            return;
        }

        if (std.mem.eql(u8, op, "pty_resize")) {
            const rows: u16 = @intCast(@min(getOptU64(obj, "rows", 24), 65535));
            const cols: u16 = @intCast(@min(getOptU64(obj, "cols", 80), 65535));
            self.pty.resize(rows, cols) catch |err| {
                try appendErrorJson(self.alloc, out, op, @errorName(err), null);
                return;
            };
            try out.appendSlice(self.alloc, "{\"ok\":true,\"op\":\"pty_resize\",\"rows\":");
            try json_util.appendU64(self.alloc, out, rows);
            try out.appendSlice(self.alloc, ",\"cols\":");
            try json_util.appendU64(self.alloc, out, cols);
            try out.appendSlice(self.alloc, "}\n");
            return;
        }

        if (std.mem.eql(u8, op, "pty_close")) {
            self.unregisterPtyEpoll();
            self.pty.close();
            self.pty.read_buf.clearRetainingCapacity();
            try out.appendSlice(self.alloc, "{\"ok\":true,\"op\":\"pty_close\",\"exit_code\":");
            try json_util.appendI64(self.alloc, out, self.pty.exit_code);
            try out.appendSlice(self.alloc, "}\n");
            return;
        }

        if (std.mem.eql(u8, op, "shutdown")) {
            self.running = false;
            try out.appendSlice(self.alloc, "{\"ok\":true,\"op\":\"shutdown\"}\n");
            return;
        }

        try appendErrorJson(self.alloc, out, op, "unknown op", null);
    }
};

pub fn runDaemon(alloc: std.mem.Allocator, cfg: DaemonConfig) c_int {
    g_stop_requested.store(false, .release);
    setSigHandler(.PIPE, linux.SIG.IGN);
    setSigHandler(.INT, handleStopSignal);
    setSigHandler(.TERM, handleStopSignal);

    var addr: c.struct_sockaddr_un = std.mem.zeroes(c.struct_sockaddr_un);
    addr.sun_family = c.AF_UNIX;
    if (cfg.sock_path.len >= addr.sun_path.len) {
        _ = c.fprintf(c.stderr, "socket path too long\n");
        return 1;
    }
    @memcpy(addr.sun_path[0..cfg.sock_path.len], cfg.sock_path);

    _ = c.unlink(cfg.sock_path.ptr);

    const listen_fd = c.socket(c.AF_UNIX, c.SOCK_STREAM | c.SOCK_NONBLOCK | c.SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        _ = c.fprintf(c.stderr, "socket creation failed\n");
        return 1;
    }
    defer {
        _ = c.close(listen_fd);
        _ = c.unlink(cfg.sock_path.ptr);
    }

    if (c.bind(listen_fd, @ptrCast(&addr), @sizeOf(c.struct_sockaddr_un)) != 0) {
        _ = c.fprintf(c.stderr, "bind failed on %s\n", cfg.sock_path.ptr);
        return 1;
    }
    if (c.listen(listen_fd, 16) != 0) {
        _ = c.fprintf(c.stderr, "listen failed\n");
        return 1;
    }

    const epfd = c.epoll_create1(c.EPOLL_CLOEXEC);
    if (epfd < 0) {
        _ = c.fprintf(c.stderr, "epoll_create1 failed\n");
        return 1;
    }
    defer _ = c.close(epfd);

    var listen_ev = c.struct_epoll_event{
        .events = c.EPOLLIN,
        .data = .{ .fd = listen_fd },
    };
    if (c.epoll_ctl(epfd, c.EPOLL_CTL_ADD, listen_fd, &listen_ev) != 0) {
        _ = c.fprintf(c.stderr, "epoll_ctl add listen_fd failed\n");
        return 1;
    }

    var state = DaemonState{
        .alloc = alloc,
        .cfg = cfg,
        .epfd = epfd,
        .io_eng = io_engine.IoEngine.init(),
        .req_arena = std.heap.ArenaAllocator.init(alloc),
    };
    defer {
        state.unregisterPtyEpoll();
        state.pty.deinit(alloc);
        state.session_log.close();
        state.io_eng.deinit();
        state.slice_buf.deinit(alloc);
        state.delta_buf.deinit(alloc);
        state.req_arena.deinit();
    }

    if (cfg.session_log) |log_path| {
        state.session_log = io_engine.SessionLog.open(log_path.ptr) catch {
            _ = c.fprintf(c.stderr, "failed to open session log %s\n", log_path.ptr);
            return 1;
        };
    }

    var client_pool: std.heap.MemoryPool(ClientConn) = .empty;
    defer client_pool.deinit(alloc);

    var clients: [MAX_CLIENTS]?*ClientConn = [_]?*ClientConn{null} ** MAX_CLIENTS;
    defer {
        for (&clients) |*slot| {
            if (slot.*) |cli| {
                _ = c.close(cli.fd);
                cli.in_buf.deinit(alloc);
                client_pool.destroy(cli);
                slot.* = null;
            }
        }
    }

    var resp_batch: std.ArrayList(u8) = .empty;
    defer resp_batch.deinit(alloc);
    resp_batch.ensureTotalCapacity(alloc, 16384) catch {};

    var events: [32]c.struct_epoll_event = undefined;
    var read_chunk: [16384]u8 = undefined;

    while (state.running and !g_stop_requested.load(.acquire)) {
        const nev = c.epoll_wait(epfd, &events, events.len, 250);
        if (nev < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            break;
        }
        if (nev == 0) {
            state.pty.pollExit();
            continue;
        }

        const count: usize = @intCast(nev);
        for (events[0..count]) |ev| {
            const fd = ev.data.fd;
            if (fd == listen_fd) {
                while (true) {
                    const cli_fd = c.accept(listen_fd, null, null);
                    if (cli_fd < 0) break;
                    setNonBlocking(cli_fd);
                    _ = c.fcntl(cli_fd, c.F_SETFD, c.FD_CLOEXEC);

                    var placed = false;
                    for (&clients) |*slot| {
                        if (slot.* == null) {
                            const conn = client_pool.create(alloc) catch break;
                            conn.* = .{ .fd = cli_fd, .in_buf = .empty };
                            var cev = c.struct_epoll_event{
                                .events = c.EPOLLIN | c.EPOLLRDHUP | c.EPOLLHUP | c.EPOLLERR,
                                .data = .{ .fd = cli_fd },
                            };
                            if (c.epoll_ctl(epfd, c.EPOLL_CTL_ADD, cli_fd, &cev) == 0) {
                                slot.* = conn;
                                placed = true;
                            } else {
                                client_pool.destroy(conn);
                            }
                            break;
                        }
                    }
                    if (!placed) {
                        _ = c.close(cli_fd);
                    }
                }
                continue;
            }

            if (state.pty.master_fd >= 0 and fd == state.pty.master_fd) {
                const hit_eof = state.pty.drain(alloc);
                state.pty.pollExit();
                if (hit_eof) {
                    state.unregisterPtyEpoll();
                }
                continue;
            }

            // Find matching client connection.
            var found_idx: ?usize = null;
            for (clients, 0..) |slot, idx| {
                if (slot) |cli| {
                    if (cli.fd == fd) {
                        found_idx = idx;
                        break;
                    }
                }
            }
            const cidx = found_idx orelse continue;
            const cli = clients[cidx].?;

            var peer_closed = false;
            while (true) {
                const n = c.read(cli.fd, &read_chunk, read_chunk.len);
                if (n > 0) {
                    const got: usize = @intCast(n);
                    if (cli.in_buf.items.len + got > MAX_CLIENT_INBUF) {
                        peer_closed = true;
                        break;
                    }
                    cli.in_buf.appendSlice(alloc, read_chunk[0..got]) catch {
                        peer_closed = true;
                        break;
                    };
                    continue;
                }
                if (n == 0) {
                    peer_closed = true;
                    break;
                }
                const err = std.c._errno().*;
                if (err == c.EINTR) continue;
                if (err == c.EAGAIN or err == c.EWOULDBLOCK) break;
                peer_closed = true;
                break;
            }

            // Process all complete NDJSON lines in one batched write.
            resp_batch.clearRetainingCapacity();
            var consumed: usize = 0;
            while (consumed < cli.in_buf.items.len) {
                const rem = cli.in_buf.items[consumed..];
                const nl_rel = simd.findByte(rem, '\n');
                if (nl_rel >= rem.len) break;

                var line = rem[0..nl_rel];
                if (line.len > 0 and line[line.len - 1] == '\r') {
                    line = line[0 .. line.len - 1];
                }
                consumed += nl_rel + 1;
                if (line.len == 0) continue;

                state.handleRequest(line, &resp_batch) catch {
                    appendErrorJson(alloc, &resp_batch, "internal", "out of memory", null) catch {};
                };
                if (!state.running) break;
            }

            if (consumed > 0) {
                const leftover = cli.in_buf.items.len - consumed;
                if (leftover > 0) {
                    std.mem.copyForwards(u8, cli.in_buf.items[0..leftover], cli.in_buf.items[consumed..]);
                }
                cli.in_buf.items.len = leftover;
            }

            if (resp_batch.items.len > 0) {
                if (!writeAllFd(cli.fd, resp_batch.items)) {
                    peer_closed = true;
                }
            }

            if (peer_closed or !state.running) {
                _ = c.epoll_ctl(epfd, c.EPOLL_CTL_DEL, cli.fd, null);
                _ = c.close(cli.fd);
                cli.in_buf.deinit(alloc);
                client_pool.destroy(cli);
                clients[cidx] = null;
            }

            if (!state.running) break;
        }
    }

    return 0;
}

/// Sends one NDJSON request over the daemon Unix socket and writes the response line to stdout.
pub fn runCtl(alloc: std.mem.Allocator, sock_path: [:0]const u8, payload: []const u8) c_int {
    setSigHandler(.PIPE, linux.SIG.IGN);

    var addr: c.struct_sockaddr_un = std.mem.zeroes(c.struct_sockaddr_un);
    addr.sun_family = c.AF_UNIX;
    if (sock_path.len >= addr.sun_path.len) {
        _ = c.fprintf(c.stderr, "socket path too long\n");
        return 1;
    }
    @memcpy(addr.sun_path[0..sock_path.len], sock_path);

    const fd = c.socket(c.AF_UNIX, c.SOCK_STREAM | c.SOCK_CLOEXEC, 0);
    if (fd < 0) {
        _ = c.fprintf(c.stderr, "socket creation failed\n");
        return 1;
    }
    defer _ = c.close(fd);

    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.struct_sockaddr_un)) != 0) {
        _ = c.fprintf(c.stderr, "connect failed on %s\n", sock_path.ptr);
        return 1;
    }

    if (!writeAllFd(fd, payload)) {
        _ = c.fprintf(c.stderr, "write failed\n");
        return 1;
    }
    if (payload.len == 0 or payload[payload.len - 1] != '\n') {
        if (!writeAllFd(fd, "\n")) {
            _ = c.fprintf(c.stderr, "write newline failed\n");
            return 1;
        }
    }

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const n = c.read(fd, &tmp, tmp.len);
        if (n > 0) {
            const chunk = tmp[0..@intCast(n)];
            const nl = simd.findByte(chunk, '\n');
            if (nl < chunk.len) {
                resp.appendSlice(alloc, chunk[0 .. nl + 1]) catch return 1;
                break;
            }
            resp.appendSlice(alloc, chunk) catch return 1;
            continue;
        }
        if (n == 0) break;
        if (std.c._errno().* == c.EINTR) continue;
        _ = c.fprintf(c.stderr, "read failed\n");
        return 1;
    }

    if (resp.items.len > 0) {
        _ = writeAllFd(1, resp.items);
    }
    return 0;
}
