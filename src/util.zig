//! File helpers and small parsing utilities for tracefs / procfs.
//!
//! All I/O helpers return Zig error unions (`!T`); failures are propagated to
//! the caller, never turned into 0/false sentinel values.

const std = @import("std");
const sys = @import("sys.zig");

pub const BufError = error{NoSpaceLeft};

/// Open `path` RDONLY and read up to `buf.len` bytes in one call.
pub fn readFile(path: [*:0]const u8, buf: []u8) !usize {
    const fd = try sys.open(path, sys.O.RDONLY | sys.O.CLOEXEC, 0);
    defer sys.closeFd(fd);
    return sys.read(fd, buf);
}

/// Open `path` WRONLY (no create/trunc: tracefs/sysfs semantics), truncation
/// is not needed for the control files this is used on; writes all bytes.
pub fn writeFile(path: [*:0]const u8, data: []const u8) !void {
    const fd = try sys.open(path, sys.O.WRONLY | sys.O.CLOEXEC, 0);
    defer sys.closeFd(fd);
    try sys.writeAll(fd, data);
}

/// Open `path` WRONLY|APPEND (kprobe_events style) and write all bytes.
pub fn writeAppend(path: [*:0]const u8, data: []const u8) !void {
    const fd = try sys.open(path, sys.O.WRONLY | sys.O.APPEND | sys.O.CLOEXEC, 0);
    defer sys.closeFd(fd);
    try sys.writeAll(fd, data);
}

/// std.fmt.bufPrintZ replacement (the std helper is not available here).
/// Returns `error.NoSpaceLeft` when the formatted text does not fit.
pub fn bufPrintZ(buf: []u8, comptime fmt: []const u8, args: anytype) BufError![:0]u8 {
    const s = std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args) catch return error.NoSpaceLeft;
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

/// Parse an unsigned decimal integer, skipping leading spaces/tabs/newlines.
pub fn parseU64(text: []const u8) ?u64 {
    var i: usize = 0;
    while (i < text.len and (text[i] == ' ' or text[i] == '\t' or text[i] == '\n' or text[i] == '\r')) i += 1;
    var v: u64 = 0;
    var any = false;
    while (i < text.len) : (i += 1) {
        const c = text[i];
        if (c < '0' or c > '9') break;
        v = v * 10 + (c - '0');
        any = true;
    }
    return if (any) v else null;
}

/// Parse a hex integer (optionally 0x-prefixed), skipping leading spaces.
pub fn parseHexU64(text: []const u8) ?u64 {
    var i: usize = 0;
    while (i < text.len and (text[i] == ' ' or text[i] == '\t' or text[i] == '\n' or text[i] == '\r')) i += 1;
    if (i + 1 < text.len and text[i] == '0' and (text[i + 1] == 'x' or text[i + 1] == 'X')) i += 2;
    var v: u64 = 0;
    var any = false;
    while (i < text.len) : (i += 1) {
        const c = text[i];
        const d: u64 = switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => c - 'a' + 10,
            'A'...'F' => c - 'A' + 10,
            else => break,
        };
        v = (v << 4) | d;
        any = true;
    }
    return if (any) v else null;
}
