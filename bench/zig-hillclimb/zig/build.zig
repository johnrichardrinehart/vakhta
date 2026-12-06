const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const step = b.option([]const u8, "step", "hill-climb step: a0|a1|a2|a3|a4") orelse "a0";
    const label = b.option([]const u8, "label", "binary label for output") orelse step;
    const enable_tui = b.option(bool, "tui", "enable optional diagnostic TUI extension") orelse false;
    const use_slab = b.option(bool, "slab", "enable MemoryPool slab allocator for AVL") orelse false;
    const use_mimalloc = b.option(bool, "mimalloc", "use static mimalloc allocator") orelse false;
    const use_smp = b.option(bool, "smp", "use Zig SmpAllocator") orelse false;
    const mimalloc_obj = b.option([]const u8, "mimalloc-obj", "path to precompiled mimalloc.o");
    const emit_bc = b.option([]const u8, "emit-bc", "emit unoptimized LLVM bitcode to path instead of exe");
    const strip = b.option(bool, "strip", "strip final executable") orelse true;
    const lto = b.option(bool, "lto", "enable full LLVM LTO") orelse true;

    const opts = b.addOptions();
    opts.addOption([:0]const u8, "step", b.allocator.dupeZ(u8, step) catch @panic("oom"));
    opts.addOption([:0]const u8, "label", b.allocator.dupeZ(u8, label) catch @panic("oom"));
    opts.addOption(bool, "enable_tui", enable_tui);
    opts.addOption(bool, "use_slab", use_slab);
    opts.addOption(bool, "use_mimalloc", use_mimalloc);
    opts.addOption(bool, "use_smp", use_smp);

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addOptions("build_options", opts);

    if (mimalloc_obj) |obj| {
        mod.addObjectFile(.{ .cwd_relative = obj });
    }

    if (emit_bc) |bc_name| {
        const obj = b.addObject(.{
            .name = label,
            .root_module = mod,
        });
        const install_bc = b.addInstallFile(obj.getEmittedLlvmBc(), bc_name);
        b.getInstallStep().dependOn(&install_bc.step);
        return;
    }

    const exe = b.addExecutable(.{
        .name = label,
        .root_module = mod,
    });
    exe.root_module.strip = strip;
    exe.lto = if (lto) .full else .none;
    b.installArtifact(exe);
}
