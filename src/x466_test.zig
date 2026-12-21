const std = @import("std");
const builtin = @import("builtin");
const sys = @import("sys.zig");
const target = @import("target.zig");
const skb = @import("skb.zig");
const status = @import("status.zig");
const util = @import("util.zig");
const trace = @import("trace.zig");

test {
    _ = @import("kallsyms.zig");
    _ = @import("ksu_test.zig");
}

fn putDataRecord(page: []u8, off: usize, etype: u16, pid: i32, fields_after_ent: []const u64, data_bytes: usize) usize {
    const tl = data_bytes / 4;
    std.mem.writeInt(u32, page[off..][0..4], @intCast(tl), .little);
    const p = off + 4;
    std.mem.writeInt(u16, page[p..][0..2], etype, .little);
    std.mem.writeInt(u32, page[p + 4 ..][0..4], @bitCast(pid), .little);
    var o = p + 8;
    for (fields_after_ent) |f| {
        std.mem.writeInt(u64, page[o..][0..8], f, .little);
        o += 8;
    }
    return off + 4 + data_bytes;
}

test "layout: 0xa40 stride, fake objects do not overlap pinfo, all slots fit 32 KiB" {
    try std.testing.expect(skb.layoutOk());
    try std.testing.expectEqual(@as(u64, 0xa40), target.TCP6_OBJECT_BYTES);
    try std.testing.expectEqual(@as(usize, target.DGRAM_LINEAR_LEN + target.DGRAM_FRAG_LEN), target.DGRAM_LEN);
    // slot 0 pinfo starts at 0x980; slot 11 pinfo+0x80 ends at 0x7ac0
    try std.testing.expectEqual(@as(usize, 0x980), skb.pinfoOffset(0));
    try std.testing.expectEqual(@as(usize, 0x7ac0), skb.pinfoOffset(11) + 0x80);
    try std.testing.expect(skb.pinfoOffset(11) + 0x80 <= target.SLAB_BYTES);
    try std.testing.expect(target.FAKE_SKB_OFF + target.SKB_FAKE_SIZE <= target.PINET6_OFFSET);
    try std.testing.expect(target.FAKE_SK_OFF + 0x168 <= target.PINET6_OFFSET);
    try std.testing.expect(target.FAKE_PROT_OFF + 0x120 <= target.PINET6_OFFSET);
    try std.testing.expect(target.FAKE_ATOMIC_OFF + 8 <= target.PINET6_OFFSET);
}

test "detect payload: marker at every slot pinfo+0x68 in the 32 KiB frag page" {
    var buf: [target.DGRAM_LEN]u8 = undefined;
    try skb.buildDetectPayload(&buf);
    var j: u64 = 0;
    while (j < target.OBJECTS_PER_SLAB) : (j += 1) {
        const off = skb.pinfoOffset(j);
        try std.testing.expectEqual(target.MARK_MAGIC, skb.readU64(&buf, off + target.PINFO_MARK));
        try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, off + target.PINFO_PKTOPTIONS));
        try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, off + target.PINFO_RXPMTU));
        try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, off + target.PINFO_OPT));
    }
    // exactly 12 markers in the frag page, none in the linear head
    var count: usize = 0;
    var off: usize = 0;
    while (off + 8 <= target.DGRAM_FRAG_LEN) : (off += 8) {
        if (skb.readU64(&buf, off) == target.MARK_MAGIC) count += 1;
    }
    try std.testing.expectEqual(@as(usize, 12), count);
    for (buf[0..target.DGRAM_LINEAR_LEN]) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "detect payload: every marker offset lies inside the 32 KiB page" {
    var buf: [target.DGRAM_LEN]u8 = undefined;
    try skb.buildDetectPayload(&buf);
    var j: u64 = 0;
    while (j < target.OBJECTS_PER_SLAB) : (j += 1) {
        const off = skb.pinfoOffset(j) + target.PINFO_MARK;
        try std.testing.expect(off + 8 <= target.DGRAM_FRAG_LEN);
        try std.testing.expectEqual(target.MARK_MAGIC, skb.readU64(&buf, off));
    }
}

test "write payload: fake skb/sk/proto and every pktoptions in the frag page" {
    var buf: [target.DGRAM_LEN]u8 = undefined;
    const B: u64 = 0xffffff8012340000;
    const slide: u64 = 0x200000;
    const pcoff: u64 = 0x123400;
    const addr: u64 = 0xffffffc0826cf890;
    const amt: u32 = 1;
    try skb.buildWritePayload(&buf, .{
        .page_base = B,
        .slide = slide,
        .pcoff = pcoff,
        .addr = addr,
        .amt = amt,
    });

    const f = target.FAKE_SKB_OFF;
    try std.testing.expectEqual(B + target.FAKE_SK_OFF, skb.readU64(&buf, f + target.SKB_SK));
    try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, f + target.SKB_REFS));
    try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, f + target.SKB_NFCT));
    try std.testing.expectEqual(@as(u8, 0), buf[target.DGRAM_LINEAR_LEN + f + target.SKB_ACTIVE_EXT]);
    try std.testing.expectEqual(target.LINK_SOCK_RFREE + slide, skb.readU64(&buf, f + target.SKB_DESTRUCTOR));
    try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, f + target.SKB_HEAD));
    try std.testing.expectEqual(@as(u8, 1 << 2), buf[target.DGRAM_LINEAR_LEN + f + target.SKB_FCLONE]);
    try std.testing.expectEqual(@as(u32, amt << 12), skb.readU32(&buf, f + target.SKB_TRUESIZE));
    try std.testing.expectEqual(@as(u32, 1), skb.readU32(&buf, f + target.SKB_USERS));
    try std.testing.expectEqual(@as(u32, 2), skb.readU32(&buf, f + target.SKB_FCLONE_CNT));

    const s = target.FAKE_SK_OFF;
    try std.testing.expectEqual(B + target.FAKE_PROT_OFF, skb.readU64(&buf, s + target.SK_PROT));
    try std.testing.expectEqual(@as(u32, 0), skb.readU32(&buf, s + target.SK_RESERVED_MEM));
    try std.testing.expectEqual(@as(u32, 0), skb.readU32(&buf, s + target.SK_FORWARD_ALLOC));

    const p = target.FAKE_PROT_OFF;
    try std.testing.expectEqual(B + target.FAKE_ATOMIC_OFF, skb.readU64(&buf, p + target.PROT_MEMORY_ALLOCATED));
    try std.testing.expectEqual(addr - pcoff, skb.readU64(&buf, p + target.PROT_PER_CPU_FW_ALLOC));
    try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, p + target.PROT_MEMORY_PRESSURE));

    var j: u64 = 0;
    while (j < target.OBJECTS_PER_SLAB) : (j += 1) {
        const off = skb.pinfoOffset(j);
        try std.testing.expectEqual(B + f, skb.readU64(&buf, off + target.PINFO_PKTOPTIONS));
        try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, off + target.PINFO_RXPMTU));
        try std.testing.expectEqual(@as(u64, 0), skb.readU64(&buf, off + target.PINFO_OPT));
    }
}

test "write payload: per_cpu_fw_alloc wrap and truesize max" {
    var buf: [target.DGRAM_LEN]u8 = undefined;
    const base = skb.WriteSpec{
        .page_base = 0xffffff8012340000,
        .slide = 0x200000,
        .pcoff = 0x1000,
        .addr = 0xffffffc0826cf890,
        .amt = 1,
    };
    var s = base;
    s.addr = 0x1000;
    s.pcoff = 0xffffffc000100000;
    try skb.buildWritePayload(&buf, s);
    var exp: u64 = 0x1000;
    exp -%= 0xffffffc000100000;
    try std.testing.expectEqual(exp, skb.readU64(&buf, target.FAKE_PROT_OFF + target.PROT_PER_CPU_FW_ALLOC));
    s = base;
    s.amt = 0x7ffff;
    try skb.buildWritePayload(&buf, s);
    try std.testing.expectEqual(@as(u32, 0x7ffff000), skb.readU32(&buf, target.FAKE_SKB_OFF + target.SKB_TRUESIZE));
}

test "write payload: rejects invalid specs" {
    var buf: [target.DGRAM_LEN]u8 = undefined;
    const base = skb.WriteSpec{
        .page_base = 0xffffff8012340000,
        .slide = 0x200000,
        .pcoff = 0x1000,
        .addr = 0xffffffc0826cf890,
        .amt = 1,
    };
    var s = base;
    s.amt = 0;
    try std.testing.expectError(error.InvalidSpec, skb.buildWritePayload(&buf, s));
    s = base;
    s.amt = 0x80000;
    try std.testing.expectError(error.InvalidSpec, skb.buildWritePayload(&buf, s));
    s = base;
    s.page_base = 0xffffff8012340100;
    try std.testing.expectError(error.InvalidSpec, skb.buildWritePayload(&buf, s));
    s = base;
    s.slide = target.SLIDE_MAX;
    try std.testing.expectError(error.InvalidSpec, skb.buildWritePayload(&buf, s));
}

test "slotOf: np = B + j*0xa40 + 0x980 for all 12 slots" {
    const B: u64 = 0xffffff8012340000;
    var j: u64 = 0;
    while (j < 12) : (j += 1) {
        const np = B + j * target.TCP6_OBJECT_BYTES + target.PINET6_OFFSET;
        try std.testing.expectEqual(@as(?u64, j), skb.slotOf(np));
    }
    try std.testing.expectEqual(@as(?u64, null), skb.slotOf(B + 0x980 + 1));
    try std.testing.expectEqual(@as(?u64, null), skb.slotOf(B + 12 * target.TCP6_OBJECT_BYTES + target.PINET6_OFFSET));
    try std.testing.expectEqual(@as(?u64, null), skb.slotOf(B + 0x18));
}

test "status parser" {
    const sample = "Name:\tsh\n" ++
        "Uid:\t2000\t2000\t2000\t2000\n" ++
        "Gid:\t2000\t2000\t2000\t2000\n" ++
        "CapInh:\t0000000000000000\n" ++
        "CapPrm:\t0000000000000000\n" ++
        "CapEff:\t0000000000000000\n" ++
        "CapBnd:\t000001ffffffffff\n" ++
        "CapAmb:\t0000000000000000\n";
    var st = status.parse(sample);
    try std.testing.expectEqual([4]u32{ 2000, 2000, 2000, 2000 }, st.uid);
    try std.testing.expectEqual([4]u32{ 2000, 2000, 2000, 2000 }, st.gid);
    try std.testing.expectEqual(@as(u64, 0), st.cap_eff);
    try std.testing.expectEqual(@as(u64, 0x1ffffffffff), st.cap_bnd);

    st = status.parse("Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nCapPrm:\tffffffffffffffff\nCapEff:\tffffffffffffffff\n");
    try std.testing.expectEqual([4]u32{ 0, 0, 0, 0 }, st.uid);
    try std.testing.expectEqual(@as(u64, 0xffffffffffffffff), st.cap_prm);
    try std.testing.expectEqual(@as(u64, 0xffffffffffffffff), st.cap_eff);
}

test "util parsers" {
    try std.testing.expectEqual(@as(?u64, 12345), util.parseU64("  12345\n"));
    try std.testing.expectEqual(@as(?u64, null), util.parseU64("  x"));
    try std.testing.expectEqual(@as(?u64, 0x82915848), util.parseHexU64("\t82915848\n"));
    try std.testing.expectEqual(@as(?u64, 0xdeadbeef), util.parseHexU64("0xdeadbeef"));
    var zbuf: [16]u8 = undefined;
    const z = try util.bufPrintZ(&zbuf, "abc{d}", .{7});
    try std.testing.expectEqualStrings("abc7", z);
}

test "trace raw parser: kprobe/kretprobe records" {
    trace.testSetIdsForTest(101, 102, 103, 104);
    var page: [4096 * 2]u8 = @splat(0);
    var off: usize = putDataRecord(
        &page,
        16,
        101,
        1234,
        &.{ 0xffffffc08052708c, 0xffffff8012340980, target.MARK_MAGIC },
        32,
    );
    off = putDataRecord(
        &page,
        off,
        102,
        1234,
        &.{ 0xffffffc08026daa0, 0x1111, 0xffffff8012345678 },
        32,
    );
    off = putDataRecord(
        &page,
        off,
        103,
        1234,
        &.{ 0xffffffc08021c38c, 0x1111, 0x2222, 0x3333, 0x4444 },
        48,
    );
    off = putDataRecord(
        &page,
        off,
        104,
        4321,
        &.{ 0xffffffc08023a290, 0xffffff8012340100, 0xffffff8012340400, 0x1000 },
        36,
    );
    std.mem.writeInt(u64, page[8..][0..8], @intCast(off - 16), .little);

    var d = trace.Drain{};
    trace.parsePages(&page, 2, &d);
    try std.testing.expectEqual(@as(usize, 1), d.u6_n);
    try std.testing.expectEqual(@as(u8, 2), d.u6[0].cpu);
    try std.testing.expectEqual(@as(i32, 1234), d.u6[0].pid);
    try std.testing.expectEqual(@as(u64, 0xffffffc08052708c), d.u6[0].ip);
    try std.testing.expectEqual(@as(u64, 0xffffff8012340980), d.u6[0].np);
    try std.testing.expectEqual(target.MARK_MAGIC, d.u6[0].mk);

    try std.testing.expectEqual(@as(usize, 1), d.pcr_n);
    try std.testing.expectEqual(@as(u64, 0xffffff8012345678), d.pcr[0].ret);
    try std.testing.expectEqual(@as(u8, 2), d.pcr[0].cpu);

    try std.testing.expectEqual(@as(usize, 1), d.pco_n);
    try std.testing.expectEqual([4]u64{ 0x1111, 0x2222, 0x3333, 0x4444 }, d.pco[0].o);

    try std.testing.expectEqual(@as(usize, 1), d.sr_n);
    try std.testing.expectEqual(@as(u64, 0xffffff8012340100), d.sr[0].skb);
    try std.testing.expectEqual(@as(u64, 0xffffff8012340400), d.sr[0].sk);
    try std.testing.expectEqual(@as(u32, 0x1000), d.sr[0].ts);
    try std.testing.expectEqual(@as(i32, 4321), d.sr[0].pid);
}

test "error union style: missing file / small buffer return named errors" {
    var zbuf: [4]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, util.bufPrintZ(&zbuf, "overflow-{d}", .{1}));
    if (builtin.os.tag == .linux) {
        var b: [8]u8 = undefined;
        try std.testing.expectError(error.NotFound, util.readFile("/no/such/o3pe-143466/file", &b));
    } else {
        // Host unit tests on Windows/macOS cannot execute raw Linux syscalls;
        // verify the errno -> named SysError mapping that backs readFile.
        try std.testing.expectEqual(@as(sys.SysError, error.NotFound), sys.errnoToError(.NOENT));
        try std.testing.expectEqual(@as(sys.SysError, error.TooManyOpenFiles), sys.errnoToError(.MFILE));
    }
}
