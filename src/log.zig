//! Tiny printf-style logging on top of the raw write syscall.
//! Everything goes to stderr so `2>&1 | tee log` captures it.

const std = @import("std");
const sys = @import("sys.zig");

pub fn emit(fd: i32, comptime fmt: []const u8, args: anytype) void {
    var buf: [2048]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    _ = sys.write(fd, s) catch {};
}

/// stderr line (primary log channel).
pub fn print(comptime fmt: []const u8, args: anytype) void {
    emit(2, fmt, args);
}
