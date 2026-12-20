const std = @import("std");

pub fn build(b: *std.Build) void {
    // Default to the device target (aarch64 Android userland, static).
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
        },
    });
    const optimize = b.standardOptimizeOption(.{
        .preferred_optimize_mode = .ReleaseSmall,
    });

    // CVE-2026-143466 chain.
    const exe = b.addExecutable(.{
        .name = "o3pe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = true,
            .single_threaded = true,
        }),
    });
    b.installArtifact(exe);

    // Host unit tests: payload layout, trace page parser, status parser,
    // util helpers, error-union style and the embedded kallsyms table.
    const test_step = b.step("test", "Run host unit tests");
    const t = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/x466_test.zig"),
            .target = b.graph.host,
            .optimize = .Debug,
        }),
    });
    const run = b.addRunArtifact(t);
    test_step.dependOn(&run.step);
}
