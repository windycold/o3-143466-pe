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

/// Machine-readable event line for the launcher app / automation:
///   O3PE_EVT v=1 <key=value ...>\n
/// The protocol is append-only: `kind=start|phase|result|exit`.  Values must
/// stay on one line; `reason=` is always the last field (free-form text).
pub fn event(comptime fmt: []const u8, args: anytype) void {
    emit(2, "O3PE_EVT v=1 " ++ fmt ++ "\n", args);
}
