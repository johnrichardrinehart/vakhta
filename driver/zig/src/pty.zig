const std = @import("std");
const linux = std.os.linux;

const c = @cImport({
    @cInclude("errno.h");
    @cInclude("fcntl.h");
    @cInclude("poll.h");
    @cInclude("signal.h");
    @cInclude("stdio.h");
    @cInclude("sys/ioctl.h");
    @cInclude("sys/wait.h");
    @cInclude("termios.h");
    @cInclude("unistd.h");
});

const MAX_BUFFER_BYTES: usize = 1024 * 1024;

fn ioctlPtr(fd: c_int, req: u32, ptr: anytype) c_int {
    const req_i: c_int = @bitCast(req);
    return c.ioctl(fd, req_i, ptr);
}

fn ioctlInt(fd: c_int, req: u32, val: c_int) c_int {
    const req_i: c_int = @bitCast(req);
    return c.ioctl(fd, req_i, val);
}

pub const PtyError = error{
    OpenPtmxFailed,
    UnlockFailed,
    GetPtsNumberFailed,
    ForkFailed,
    InvalidArgv,
    NotOpen,
    WriteFailed,
    ResizeFailed,
    OutOfMemory,
};

pub const PtySession = struct {
    master_fd: c_int = -1,
    child_pid: c.pid_t = -1,
    pty_id: u32 = 0,
    eof: bool = false,
    exited: bool = false,
    exit_code: i32 = 0,
    last_errno: c_int = 0,
    read_buf: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *PtySession, alloc: std.mem.Allocator) void {
        self.close();
        self.read_buf.deinit(alloc);
    }

    pub fn isOpen(self: *const PtySession) bool {
        return self.master_fd >= 0 or self.child_pid > 0;
    }

    pub fn open(
        self: *PtySession,
        arena: std.mem.Allocator,
        argv: []const []const u8,
        rows: u16,
        cols: u16,
    ) PtyError!void {
        if (argv.len == 0) return error.InvalidArgv;
        self.close();
        self.read_buf.clearRetainingCapacity();
        self.eof = false;
        self.exited = false;
        self.exit_code = 0;
        self.last_errno = 0;

        // Prepare null-terminated argv before fork so child performs zero allocations.
        var c_argv = arena.alloc(?[*:0]const u8, argv.len + 1) catch return error.OutOfMemory;
        for (argv, 0..) |arg, idx| {
            const z = arena.dupeZ(u8, arg) catch return error.OutOfMemory;
            c_argv[idx] = z.ptr;
        }
        c_argv[argv.len] = null;

        const master = c.open("/dev/ptmx", c.O_RDWR | c.O_NOCTTY | c.O_CLOEXEC);
        if (master < 0) {
            self.last_errno = std.c._errno().*;
            return error.OpenPtmxFailed;
        }

        var unlock: c_int = 0;
        if (ioctlPtr(master, c.TIOCSPTLCK, &unlock) != 0) {
            self.last_errno = std.c._errno().*;
            _ = c.close(master);
            return error.UnlockFailed;
        }

        var ptn: c_uint = 0;
        if (ioctlPtr(master, c.TIOCGPTN, &ptn) != 0) {
            self.last_errno = std.c._errno().*;
            _ = c.close(master);
            return error.GetPtsNumberFailed;
        }

        var pts_path: [64]u8 = undefined;
        const pts_slice = std.fmt.bufPrintZ(&pts_path, "/dev/pts/{d}", .{ptn}) catch {
            _ = c.close(master);
            return error.GetPtsNumberFailed;
        };

        var ws = c.struct_winsize{
            .ws_row = if (rows == 0) 24 else rows,
            .ws_col = if (cols == 0) 80 else cols,
            .ws_xpixel = 0,
            .ws_ypixel = 0,
        };
        _ = ioctlPtr(master, c.TIOCSWINSZ, &ws);

        const pid = c.fork();
        if (pid < 0) {
            self.last_errno = std.c._errno().*;
            _ = c.close(master);
            return error.ForkFailed;
        }

        if (pid == 0) {
            // Child process: start new session and acquire controlling terminal.
            var sa_dfl = linux.Sigaction{
                .handler = .{ .handler = linux.SIG.DFL },
                .mask = linux.sigemptyset(),
                .flags = 0,
            };
            _ = linux.sigaction(.PIPE, &sa_dfl, null);
            _ = linux.sigaction(.INT, &sa_dfl, null);
            _ = linux.sigaction(.TERM, &sa_dfl, null);
            _ = c.setsid();
            const slave = c.open(pts_slice.ptr, c.O_RDWR);
            if (slave < 0) c._exit(126);
            _ = ioctlInt(slave, c.TIOCSCTTY, 0);
            _ = ioctlPtr(slave, c.TIOCSWINSZ, &ws);

            _ = c.dup2(slave, 0);
            _ = c.dup2(slave, 1);
            _ = c.dup2(slave, 2);
            if (slave > 2) _ = c.close(slave);
            _ = c.close(master);

            _ = c.execvp(c_argv[0].?, @ptrCast(c_argv.ptr));
            c._exit(127);
        }

        // Parent process: mark master fd non-blocking for epoll draining.
        const flags = c.fcntl(master, c.F_GETFL, @as(c_int, 0));
        if (flags >= 0) {
            _ = c.fcntl(master, c.F_SETFL, flags | c.O_NONBLOCK);
        }

        self.master_fd = master;
        self.child_pid = pid;
        self.pty_id +%= 1;
        if (self.pty_id == 0) self.pty_id = 1;
    }

    pub fn drain(self: *PtySession, alloc: std.mem.Allocator) bool {
        if (self.master_fd < 0) return true;
        var tmp: [4096]u8 = undefined;
        while (true) {
            const n = c.read(self.master_fd, &tmp, tmp.len);
            if (n > 0) {
                const got: usize = @intCast(n);
                const avail = if (self.read_buf.items.len < MAX_BUFFER_BYTES)
                    MAX_BUFFER_BYTES - self.read_buf.items.len
                else
                    0;
                const keep = @min(got, avail);
                if (keep > 0) {
                    self.read_buf.appendSlice(alloc, tmp[0..keep]) catch {};
                }
                continue;
            }
            if (n == 0) {
                self.eof = true;
                return true;
            }
            const err = std.c._errno().*;
            if (err == c.EINTR) continue;
            if (err == c.EAGAIN or err == c.EWOULDBLOCK) return false;
            // Linux PTY masters return EIO once all slave descriptors close.
            self.eof = true;
            return true;
        }
    }

    pub fn pollExit(self: *PtySession) void {
        if (self.child_pid <= 0 or self.exited) return;
        var status: c_int = 0;
        const rc = c.waitpid(self.child_pid, &status, c.WNOHANG);
        if (rc == self.child_pid) {
            self.exited = true;
            self.child_pid = -1;
            self.exit_code = decodeWaitStatus(status);
        }
    }

    pub fn readWait(self: *PtySession, alloc: std.mem.Allocator, timeout_ms: i32) void {
        _ = self.drain(alloc);
        self.pollExit();

        if (self.read_buf.items.len == 0 and !self.eof and self.master_fd >= 0 and timeout_ms > 0) {
            var pfd = c.struct_pollfd{
                .fd = self.master_fd,
                .events = c.POLLIN | c.POLLHUP,
                .revents = 0,
            };
            const prc = c.poll(&pfd, 1, timeout_ms);
            if (prc > 0) {
                _ = self.drain(alloc);
            }
            self.pollExit();
        }

        if (self.eof and !self.exited and self.child_pid > 0) {
            // Slave closed; give the child a brief non-blocking poll to settle exit status.
            for (0..10) |_| {
                self.pollExit();
                if (self.exited) break;
                _ = c.usleep(1000);
            }
        }
    }

    pub fn writeAll(self: *PtySession, data: []const u8) PtyError!usize {
        if (self.master_fd < 0) return error.NotOpen;
        var sent: usize = 0;
        while (sent < data.len) {
            const n = c.write(self.master_fd, data.ptr + sent, data.len - sent);
            if (n > 0) {
                sent += @intCast(n);
                continue;
            }
            if (n < 0) {
                const err = std.c._errno().*;
                if (err == c.EINTR) continue;
                if (err == c.EAGAIN or err == c.EWOULDBLOCK) {
                    var pfd = c.struct_pollfd{
                        .fd = self.master_fd,
                        .events = c.POLLOUT,
                        .revents = 0,
                    };
                    if (c.poll(&pfd, 1, 1000) <= 0) return error.WriteFailed;
                    continue;
                }
            }
            return error.WriteFailed;
        }
        return sent;
    }

    pub fn resize(self: *PtySession, rows: u16, cols: u16) PtyError!void {
        if (self.master_fd < 0) return error.NotOpen;
        var ws = c.struct_winsize{
            .ws_row = if (rows == 0) 24 else rows,
            .ws_col = if (cols == 0) 80 else cols,
            .ws_xpixel = 0,
            .ws_ypixel = 0,
        };
        if (ioctlPtr(self.master_fd, c.TIOCSWINSZ, &ws) != 0) {
            return error.ResizeFailed;
        }
    }

    pub fn close(self: *PtySession) void {
        if (self.master_fd >= 0) {
            _ = c.close(self.master_fd);
            self.master_fd = -1;
        }
        if (self.child_pid > 0) {
            self.pollExit();
            if (!self.exited) {
                _ = c.kill(self.child_pid, c.SIGHUP);
                for (0..20) |_| {
                    self.pollExit();
                    if (self.exited) break;
                    _ = c.usleep(5000);
                }
            }
            if (!self.exited and self.child_pid > 0) {
                _ = c.kill(self.child_pid, c.SIGKILL);
                var status: c_int = 0;
                const rc = c.waitpid(self.child_pid, &status, 0);
                if (rc == self.child_pid) {
                    self.exit_code = decodeWaitStatus(status);
                }
                self.exited = true;
                self.child_pid = -1;
            }
        }
        self.eof = true;
    }

    fn decodeWaitStatus(status: c_int) i32 {
        const sig = status & 0x7f;
        if (sig == 0) {
            return (status >> 8) & 0xff;
        }
        return 128 + sig;
    }
};
