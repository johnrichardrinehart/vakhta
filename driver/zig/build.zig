const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const enable_tui = b.option(bool, "tui", "enable optional diagnostic TUI extension") orelse false;
    const strip = b.option(bool, "strip", "strip final executable") orelse true;
    const lto = b.option(bool, "lto", "enable full LLVM LTO") orelse true;

    const opts = b.addOptions();
    opts.addOption(bool, "enable_tui", enable_tui);
    opts.addOption([:0]const u8, "version", "0.1.0");

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addOptions("build_options", opts);

    const exe = b.addExecutable(.{
        .name = "vakhta-driver",
        .root_module = mod,
    });
    exe.root_module.strip = strip;
    exe.lto = if (lto) .full else .none;
    exe.link_gc_sections = true;
    b.installArtifact(exe);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    test_mod.addOptions("build_options", opts);

    const unit_tests = b.addTest(.{
        .root_module = test_mod,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run Zig driver unit tests");
    test_step.dependOn(&run_unit_tests.step);
}
