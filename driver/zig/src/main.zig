const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const daemon = @import("daemon.zig");

const c = @cImport({
    @cInclude("stdio.h");
    @cInclude("stdlib.h");
});

// Disable Zig 0.16's default 256 KiB threadlocal signal_stack in PT_TLS (.tbss).
// Without this, static musl __init_tls overflows builtin_tls and executes an extra
// 264 KiB mmap() on every process start.
pub const std_options: std.Options = .{
    .signal_stack_size = null,
};

const tui_diag = if (build_options.enable_tui) @import("tui_diag.zig") else struct {};

fn archName() [:0]const u8 {
    return switch (builtin.cpu.arch) {
        .aarch64 => "aarch64",
        .x86_64 => "x86_64",
        else => @tagName(builtin.cpu.arch),
    };
}

fn printUsage() void {
    _ = c.puts(
        "Usage:\n" ++
            "  vakhta-driver --version\n" ++
            "  vakhta-driver daemon --sock <path> [--server http://host:port] [--session <id>] [--epoch <n>] [--session-log <path>]\n" ++
            "  vakhta-driver ctl --sock <path> '<json-request>'\n" ++
            "  vakhta-driver tui-diag",
    );
}

pub export fn main(argc: c_int, argv: [*][*:0]u8) c_int {
    const argc_u: usize = if (argc > 0) @intCast(argc) else 0;
    if (argc_u < 2) {
        printUsage();
        return 2;
    }

    const cmd = std.mem.span(argv[1]);
    if (std.mem.eql(u8, cmd, "--version") or std.mem.eql(u8, cmd, "-V")) {
        _ = c.puts(
            "vakhta-driver " ++ build_options.version ++
                " tui=" ++ (if (comptime build_options.enable_tui) "true" else "false") ++
                " arch=" ++ comptime archName(),
        );
        return 0;
    }

    if (std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h")) {
        printUsage();
        return 0;
    }

    if (std.mem.eql(u8, cmd, "tui-diag")) {
        if (comptime build_options.enable_tui) {
            const bytes = tui_diag.runTuiDiag(100);
            _ = c.printf("tui_diag bytes=%llu\n", @as(c_ulonglong, bytes));
            return 0;
        } else {
            _ = c.fprintf(c.stderr, "tui-diag is disabled in headless production build (-Dtui=false)\n");
            return 2;
        }
    }

    const alloc = std.heap.c_allocator;

    if (std.mem.eql(u8, cmd, "daemon")) {
        var sock_path: ?[:0]const u8 = null;
        var server_url: ?[]const u8 = null;
        var session_id: ?[]const u8 = null;
        var epoch: u64 = 1;
        var session_log: ?[:0]const u8 = null;

        var i: usize = 2;
        while (i < argc_u) : (i += 1) {
            const arg = std.mem.span(argv[i]);
            if (std.mem.eql(u8, arg, "--sock") and i + 1 < argc_u) {
                i += 1;
                sock_path = std.mem.span(argv[i]);
            } else if (std.mem.eql(u8, arg, "--server") and i + 1 < argc_u) {
                i += 1;
                server_url = std.mem.span(argv[i]);
            } else if (std.mem.eql(u8, arg, "--session") and i + 1 < argc_u) {
                i += 1;
                session_id = std.mem.span(argv[i]);
            } else if (std.mem.eql(u8, arg, "--epoch") and i + 1 < argc_u) {
                i += 1;
                epoch = std.fmt.parseInt(u64, std.mem.span(argv[i]), 10) catch {
                    _ = c.fprintf(c.stderr, "invalid --epoch value\n");
                    return 2;
                };
            } else if (std.mem.eql(u8, arg, "--session-log") and i + 1 < argc_u) {
                i += 1;
                session_log = std.mem.span(argv[i]);
            } else {
                _ = c.fprintf(c.stderr, "unknown daemon flag: %s\n", argv[i]);
                return 2;
            }
        }

        const sp = sock_path orelse {
            _ = c.fprintf(c.stderr, "daemon requires --sock <path>\n");
            return 2;
        };
        return daemon.runDaemon(alloc, .{
            .sock_path = sp,
            .server_url = server_url,
            .session_id = session_id,
            .epoch = epoch,
            .session_log = session_log,
        });
    }

    if (std.mem.eql(u8, cmd, "ctl")) {
        var sock_path: ?[:0]const u8 = null;
        var payload: ?[]const u8 = null;

        var i: usize = 2;
        while (i < argc_u) : (i += 1) {
            const arg = std.mem.span(argv[i]);
            if (std.mem.eql(u8, arg, "--sock") and i + 1 < argc_u) {
                i += 1;
                sock_path = std.mem.span(argv[i]);
            } else if (payload == null) {
                payload = arg;
            } else {
                _ = c.fprintf(c.stderr, "unexpected ctl argument: %s\n", argv[i]);
                return 2;
            }
        }

        const sp = sock_path orelse {
            _ = c.fprintf(c.stderr, "ctl requires --sock <path>\n");
            return 2;
        };
        const req = payload orelse {
            _ = c.fprintf(c.stderr, "ctl requires a JSON request argument\n");
            return 2;
        };
        return daemon.runCtl(alloc, sp, req);
    }

    _ = c.fprintf(c.stderr, "unknown subcommand: %s\n", argv[1]);
    printUsage();
    return 2;
}
