//! `/proc/self/status` parsing (Uid/Gid/Cap*).

const std = @import("std");
const sys = @import("sys.zig");
const util = @import("util.zig");

pub const Status = struct {
    /// real, effective, saved, fs
    uid: [4]u32 = @splat(0),
    gid: [4]u32 = @splat(0),
    cap_inh: u64 = 0,
    cap_prm: u64 = 0,
    cap_eff: u64 = 0,
    cap_bnd: u64 = 0,
    cap_amb: u64 = 0,
};

fn parseInts(line: []const u8, out: []u32) void {
    var s = line;
    var i: usize = 0;
    while (i < out.len) : (i += 1) {
        while (s.len > 0 and (s[0] == ' ' or s[0] == '\t')) s = s[1..];
        if (s.len == 0) break;
        var v: u64 = 0;
        var any = false;
        var j: usize = 0;
        while (j < s.len and s[j] >= '0' and s[j] <= '9') : (j += 1) {
            v = v * 10 + (s[j] - '0');
            any = true;
        }
        if (!any) break;
        out[i] = @truncate(v);
        s = s[j..];
    }
}

pub fn parse(text: []const u8) Status {
    var st = Status{};
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line_raw| {
        var line: []const u8 = line_raw;
        while (line.len > 0 and (line[0] == ' ' or line[0] == '\t')) line = line[1..];
        if (std.mem.startsWith(u8, line, "Uid:")) {
            parseInts(line[4..], &st.uid);
        } else if (std.mem.startsWith(u8, line, "Gid:")) {
            parseInts(line[4..], &st.gid);
        } else if (std.mem.startsWith(u8, line, "CapInh:")) {
            st.cap_inh = util.parseHexU64(line[7..]) orelse 0;
        } else if (std.mem.startsWith(u8, line, "CapPrm:")) {
            st.cap_prm = util.parseHexU64(line[7..]) orelse 0;
        } else if (std.mem.startsWith(u8, line, "CapEff:")) {
            st.cap_eff = util.parseHexU64(line[7..]) orelse 0;
        } else if (std.mem.startsWith(u8, line, "CapBnd:")) {
            st.cap_bnd = util.parseHexU64(line[7..]) orelse 0;
        } else if (std.mem.startsWith(u8, line, "CapAmb:")) {
            st.cap_amb = util.parseHexU64(line[7..]) orelse 0;
        }
    }
    return st;
}

var g_buf: [8192]u8 = undefined;

pub fn read() !Status {
    const n = try util.readFile("/proc/self/status", &g_buf);
    if (n == 0) return error.EmptyFile;
    return parse(g_buf[0..n]);
}

/// All 41 capability bits that a full root cred carries.
pub const CAP_FULL_MASK: u64 = 0x1ffffffffff;
