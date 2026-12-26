//! Thin aarch64 Linux syscall layer for the CVE-2026-143466 research.
//!
//! Zig 0.17.1, no libc; std.os.linux / std.posix wrappers (raw syscall only
//! for operations the standard library does not wrap, e.g. finit_module).
//!
//! Style rules (Zig-native, not C):
//!   * Fallible calls return `SysError!T`; there is no `-1` in-band error.
//!   * Values that may legitimately be absent are `?T`.
//!   * Multi-value results come back as structs (`FdPair`, `RLimit`, ...),
//!     not out-pointers.
//!   * `EINTR` is retried inside `read`/`write`/`sleepMs`.  Every other errno
//!     is mapped to a named member of `SysError` by `errnoToError`; there is
//!     no errno global, no out-parameter and no sentinel return value.
//!   * Address/value arguments are `anytype` pointers to extern structs, so
//!     `try sys.bind(fd, &addr)` needs no cast and no manual length.
//!
//! This module is self-contained: copy `sys.zig` into a project or import it
//! as a module (`zig-sys/build.zig` exposes it as `"sys"`).

const std = @import("std");
const linux = std.os.linux;

pub const fd_t = i32;
pub const Errno = linux.E;
pub const page_align = std.heap.page_size_min;

// ---------------------------------------------------------------------------
// Error handling
// ---------------------------------------------------------------------------

pub const SysError = error{
    WouldBlock,
    Interrupted,
    BadFd,
    BrokenPipe,
    PermissionDenied,
    NotFound,
    AlreadyExists,
    InvalidArgument,
    OutOfMemory,
    NoBufferSpace,
    NoSpaceLeft,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    ReadOnlyFileSystem,
    NameTooLong,
    TooManyOpenFiles,
    FileTooLarge,
    NoDevice,
    NotSocket,
    AddressInUse,
    AddressNotAvailable,
    AddressFamilyNotSupported,
    ConnectionRefused,
    ConnectionReset,
    ConnectionAborted,
    NotConnected,
    AlreadyConnected,
    InProgress,
    TimedOut,
    MessageTooBig,
    ProtocolNotSupported,
    OperationNotSupported,
    Overflow,
    Canceled,
    Unexpected,
};

pub fn errnoToError(e: Errno) SysError {
    return switch (e) {
        .PERM, .ACCES => error.PermissionDenied,
        .NOENT => error.NotFound,
        .INTR => error.Interrupted,
        .BADF => error.BadFd,
        .AGAIN => error.WouldBlock,
        .NOMEM => error.OutOfMemory,
        .EXIST => error.AlreadyExists,
        .NODEV => error.NoDevice,
        .NOTDIR => error.NotDirectory,
        .ISDIR => error.IsDirectory,
        .INVAL => error.InvalidArgument,
        .NFILE, .MFILE => error.TooManyOpenFiles,
        .FBIG => error.FileTooLarge,
        .NOSPC => error.NoSpaceLeft,
        .PIPE => error.BrokenPipe,
        .ROFS => error.ReadOnlyFileSystem,
        .NAMETOOLONG => error.NameTooLong,
        .NOTEMPTY => error.NotEmpty,
        .OVERFLOW => error.Overflow,
        .NOTSOCK => error.NotSocket,
        .MSGSIZE => error.MessageTooBig,
        .PROTONOSUPPORT => error.ProtocolNotSupported,
        .OPNOTSUPP => error.OperationNotSupported,
        .AFNOSUPPORT => error.AddressFamilyNotSupported,
        .ADDRINUSE => error.AddressInUse,
        .ADDRNOTAVAIL => error.AddressNotAvailable,
        .CONNABORTED => error.ConnectionAborted,
        .CONNRESET => error.ConnectionReset,
        .NOBUFS => error.NoBufferSpace,
        .ISCONN => error.AlreadyConnected,
        .NOTCONN => error.NotConnected,
        .TIMEDOUT => error.TimedOut,
        .CONNREFUSED => error.ConnectionRefused,
        .ALREADY => error.InProgress,
        .INPROGRESS => error.InProgress,
        .CANCELED => error.Canceled,
        else => error.Unexpected,
    };
}

inline fn fdArg(fd: fd_t) u32 {
    return @bitCast(fd);
}

inline fn check(r: usize) SysError!usize {
    const e = linux.errno(r);
    if (e == .SUCCESS) return r;
    return errnoToError(e);
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const AT_FDCWD: fd_t = -100;

pub const O = struct {
    pub const RDONLY: u32 = 0;
    pub const WRONLY: u32 = 1;
    pub const RDWR: u32 = 2;
    pub const CREAT: u32 = 0o100;
    pub const EXCL: u32 = 0o200;
    pub const TRUNC: u32 = 0o1000;
    pub const APPEND: u32 = 0o2000;
    pub const NONBLOCK: u32 = 0o4000;
    pub const DIRECTORY: u32 = 0o200000;
    pub const CLOEXEC: u32 = 0o2000000;
};

pub const SEEK = struct {
    pub const SET: u32 = 0;
    pub const CUR: u32 = 1;
    pub const END: u32 = 2;
};

pub const AF = struct {
    pub const UNSPEC: u16 = 0;
    pub const UNIX: u16 = 1;
    pub const INET: u16 = 2;
    pub const INET6: u16 = 10;
};

pub const SOCK = struct {
    pub const STREAM: u32 = 1;
    pub const DGRAM: u32 = 2;
    pub const RAW: u32 = 3;
    pub const NONBLOCK: u32 = 0x800;
    pub const CLOEXEC: u32 = 0x80000;
};

pub const IPPROTO = struct {
    pub const IP: u32 = 0;
    pub const TCP: u32 = 6;
    pub const UDP: u32 = 17;
    pub const IPV6: u32 = 41;
};

pub const SOL = struct {
    pub const SOCKET: u32 = 1;
};

/// SOL_SOCKET level options.
pub const SO = struct {
    pub const REUSEADDR: u32 = 2;
    pub const ERROR: u32 = 4;
    pub const SNDBUF: u32 = 7;
    pub const RCVBUF: u32 = 8;
    pub const LINGER: u32 = 13;
    pub const ATTACH_FILTER: u32 = 26;
    pub const DETACH_FILTER: u32 = 27;
    pub const MEMINFO: u32 = 55;
};

/// IPPROTO_IPV6 level options (IPV6_ADDRFORM is the 143466 bug trigger).
pub const IPV6 = struct {
    pub const ADDRFORM: u32 = 1;
    pub const V6ONLY: u32 = 26;
    pub const MINHOPCOUNT: u32 = 73;
};

/// IPPROTO_IP level options.
pub const IP = struct {
    pub const MTU_DISCOVER: u32 = 10;
    pub const MINTTL: u32 = 21;
};

/// IPPROTO_TCP level options.
pub const TCP = struct {
    pub const NODELAY: u32 = 1;
    pub const DEFER_ACCEPT: u32 = 9;
    pub const INFO: u32 = 11;
    pub const USER_TIMEOUT: u32 = 18;
};

pub const MSG = struct {
    pub const PEEK: u32 = 0x2;
    pub const DONTWAIT: u32 = 0x40;
    pub const NOSIGNAL: u32 = 0x4000;
    pub const MORE: u32 = 0x8000;
};

pub const F = struct {
    pub const GETFD: u32 = 1;
    pub const SETFD: u32 = 2;
    pub const GETFL: u32 = 3;
    pub const SETFL: u32 = 4;
    pub const SETPIPE_SZ: u32 = 1031;
    pub const GETPIPE_SZ: u32 = 1032;
};

pub const RLIMIT_NOFILE: u32 = 7;

pub const PROT = struct {
    pub const READ: u32 = 1;
    pub const WRITE: u32 = 2;
    pub const EXEC: u32 = 4;
};

pub const MAP = struct {
    pub const SHARED: u32 = 1;
    pub const PRIVATE: u32 = 2;
    pub const FIXED: u32 = 0x10;
    pub const ANONYMOUS: u32 = 0x20;
    pub const NORESERVE: u32 = 0x4000;
    pub const POPULATE: u32 = 0x8000;
};

pub const FUTEX = struct {
    pub const WAIT: u32 = 0;
    pub const WAKE: u32 = 1;
    pub const PRIVATE: u32 = 128;
    pub const WAIT_PRIVATE: u32 = WAIT | PRIVATE;
    pub const WAKE_PRIVATE: u32 = WAKE | PRIVATE;
};

pub const SIG = struct {
    pub const HUP: u32 = 1;
    pub const INT: u32 = 2;
    pub const QUIT: u32 = 3;
    pub const KILL: u32 = 9;
    pub const PIPE: u32 = 13;
    pub const TERM: u32 = 15;
};

// ---------------------------------------------------------------------------
// Data structs (extern, aarch64 Linux ABI)
// ---------------------------------------------------------------------------

pub const Sockaddr = extern struct { family: u16, data: [126]u8 };

pub const SockaddrIn = extern struct {
    family: u16,
    port: u16, // network byte order (use htons)
    addr: [4]u8, // network byte order bytes, e.g. .{ 127, 0, 0, 1 }
    zero: [8]u8,
};

pub const SockaddrIn6 = extern struct {
    family: u16,
    port: u16, // network byte order (use htons)
    flowinfo: u32,
    addr: [16]u8,
    scope_id: u32,
};

pub const Timespec = extern struct { sec: i64, nsec: i64 };
pub const RLimit = extern struct { cur: u64, max: u64 };

/// Host-to-network byte order for 16-bit port fields (aarch64/x86 are LE).
pub fn htons(port: u16) u16 {
    return @byteSwap(port);
}

/// All-zero `sockaddr` with `AF_UNSPEC` (the `connect(AF_UNSPEC)` role switch).
pub fn sockaddrUnspec() Sockaddr {
    return .{ .family = AF.UNSPEC, .data = @splat(0) };
}

pub fn sockaddrIn4(port: u16, addr: [4]u8) SockaddrIn {
    return .{ .family = AF.INET, .port = htons(port), .addr = addr, .zero = @splat(0) };
}

pub fn sockaddrIn6(port: u16, addr: [16]u8, scope_id: u32) SockaddrIn6 {
    return .{ .family = AF.INET6, .port = htons(port), .flowinfo = 0, .addr = addr, .scope_id = scope_id };
}

pub const in6_any: [16]u8 = @splat(0);

/// A pair of fds as returned by `pipe2` (a = read end, b = write end) and
/// `socketpair` (two connected ends).
pub const FdPair = struct {
    a: fd_t,
    b: fd_t,

    pub fn close(self: FdPair) void {
        closeFd(self.a);
        closeFd(self.b);
    }
};

// ---------------------------------------------------------------------------
// File / descriptor primitives
// ---------------------------------------------------------------------------

/// Best-effort close; the fd is invalid afterwards either way.
pub fn closeFd(fd: fd_t) void {
    _ = linux.close(fd);
}

pub fn open(path: [*:0]const u8, flags: u32, mode: u32) !fd_t {
    return openat(AT_FDCWD, path, flags, mode);
}

pub fn openat(dirfd: fd_t, path: [*:0]const u8, flags: u32, mode: u32) !fd_t {
    const r = try check(linux.openat(dirfd, path, @bitCast(flags), mode));
    return @intCast(r);
}

/// Single `read`; retries `EINTR`.  Returns 0 on EOF.  May return a short read.
pub fn read(fd: fd_t, buf: []u8) !usize {
    if (buf.len == 0) return 0;
    while (true) {
        const r = linux.read(fd, buf.ptr, buf.len);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return r,
            .INTR => continue,
            else => return errnoToError(e),
        }
    }
}

/// Single `write`; retries `EINTR`.  May return a short write.
/// Note: a pipe/socket write can raise SIGPIPE unless `ignoreSigpipe()` was
/// called (or `send(..., MSG.NOSIGNAL)` is used).
pub fn write(fd: fd_t, buf: []const u8) !usize {
    if (buf.len == 0) return 0;
    while (true) {
        const r = linux.write(fd, buf.ptr, buf.len);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return r,
            .INTR => continue,
            else => return errnoToError(e),
        }
    }
}

/// Write the whole buffer, looping on short writes.
pub fn writeAll(fd: fd_t, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = try write(fd, bytes[off..]);
        if (n == 0) return error.Unexpected;
        off += n;
    }
}

pub fn lseek(fd: fd_t, offset: i64, whence: u32) !u64 {
    const r = try check(linux.lseek(fd, offset, whence));
    return @intCast(r);
}

/// POSIX `dup2` semantics; uses `dup3` since aarch64 has no `dup2`.
pub fn dup2(old_fd: fd_t, new_fd: fd_t) !fd_t {
    if (old_fd == new_fd) return old_fd;
    const r = try check(linux.dup3(old_fd, new_fd, 0));
    return @intCast(r);
}

/// `pipe2(flags)`; `flags` may contain `O.NONBLOCK | O.CLOEXEC`.
/// Returns `{ .a = read end, .b = write end }`.
pub fn pipe2(flags: u32) !FdPair {
    var fds: [2]fd_t = undefined;
    _ = try check(linux.pipe2(&fds, @bitCast(flags)));
    return .{ .a = fds[0], .b = fds[1] };
}

pub fn memfdCreate(name: [*:0]const u8, flags: u32) !fd_t {
    const r = try check(linux.memfd_create(name, flags));
    return @intCast(r);
}

pub fn finitModule(fd: fd_t, params: ?[*:0]const u8, flags: u32) !void {
    // std.os.linux has no finit_module wrapper; this is one of the few
    // operations that must stay a direct syscall.
    const p: usize = if (params) |x| @intFromPtr(x) else 0;
    _ = try check(linux.syscall3(.finit_module, @as(u32, @bitCast(fd)), p, flags));
}

/// prlimit64(pid=0) query for the calling process.
pub fn getrlimit(resource: u32) !RLimit {
    var lim: linux.rlimit = undefined;
    _ = try check(linux.getrlimit(@enumFromInt(resource), &lim));
    return .{ .cur = lim.cur, .max = lim.max };
}

pub fn setrlimit(resource: u32, lim: RLimit) !void {
    var rl = linux.rlimit{ .cur = lim.cur, .max = lim.max };
    _ = try check(linux.setrlimit(@enumFromInt(resource), &rl));
}

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

pub fn socket(domain: u32, socket_type: u32, protocol: u32) !fd_t {
    const r = try check(linux.socket(domain, socket_type, protocol));
    return @intCast(r);
}

pub fn socketpair(domain: u32, socket_type: u32, protocol: u32) !FdPair {
    var fds: [2]fd_t = undefined;
    _ = try check(linux.socketpair(domain, socket_type, protocol, &fds));
    return .{ .a = fds[0], .b = fds[1] };
}

/// `addr` is a pointer to a `Sockaddr` / `SockaddrIn` / `SockaddrIn6`.
pub fn bind(fd: fd_t, addr: anytype) !void {
    const T = @TypeOf(addr.*);
    _ = try check(linux.bind(fd, @ptrCast(addr), @sizeOf(T)));
}

pub fn listen(fd: fd_t, backlog: u32) !void {
    _ = try check(linux.listen(fd, backlog));
}

pub fn accept(fd: fd_t) !fd_t {
    return accept4(fd, 0);
}

pub fn accept4(fd: fd_t, flags: u32) !fd_t {
    const r = try check(linux.accept4(fd, null, null, flags));
    return @intCast(r);
}

/// `addr` is a pointer to a `Sockaddr` / `SockaddrIn` / `SockaddrIn6`.
pub fn connect(fd: fd_t, addr: anytype) !void {
    const T = @TypeOf(addr.*);
    _ = try check(linux.connect(fd, @ptrCast(addr), @sizeOf(T)));
}

/// Returns the bound local address (full 128-byte storage; inspect `family`).
pub fn getsockname(fd: fd_t) !Sockaddr {
    var sa = Sockaddr{ .family = 0, .data = @splat(0) };
    var len: linux.socklen_t = @sizeOf(Sockaddr);
    _ = try check(linux.getsockname(fd, @ptrCast(&sa), &len));
    return sa;
}

/// `value` is a pointer to the option value (e.g. `&val` for an i32).
pub fn setsockopt(fd: fd_t, level: u32, opt: u32, value: anytype) !void {
    const T = @TypeOf(value.*);
    _ = try check(linux.setsockopt(fd, @intCast(level), opt, @ptrCast(value), @sizeOf(T)));
}

pub fn setsockoptInt(fd: fd_t, level: u32, opt: u32, value: i32) !void {
    var v = value;
    return setsockopt(fd, level, opt, &v);
}

/// aarch64 has no `send`/`recv` syscalls; these wrap `sendto`/`recvfrom`
/// with a null address.
pub fn send(fd: fd_t, buf: []const u8, flags: u32) !usize {
    return sendto(fd, buf, flags, null, 0);
}

pub fn sendto(fd: fd_t, buf: []const u8, flags: u32, addr: ?*const anyopaque, addrlen: u32) !usize {
    const ap: ?*const linux.sockaddr = if (addr) |p| @ptrCast(@alignCast(p)) else null;
    return check(linux.sendto(fd, buf.ptr, buf.len, flags, ap, addrlen));
}

pub fn recv(fd: fd_t, buf: []u8, flags: u32) !usize {
    return recvfrom(fd, buf, flags, null, null);
}

pub fn recvfrom(fd: fd_t, buf: []u8, flags: u32, addr: ?*Sockaddr, addrlen: ?*u32) !usize {
    const ap: ?*linux.sockaddr = if (addr) |p| @ptrCast(p) else null;
    return check(linux.recvfrom(fd, buf.ptr, buf.len, flags, ap, addrlen));
}

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

/// Anonymous/file `mmap`; returns a page-aligned slice on success.
pub fn mmap(length: usize, prot: u32, flags: u32, fd: fd_t, offset: usize) ![]align(page_align) u8 {
    if (length == 0) return error.InvalidArgument;
    const r = try check(linux.mmap(null, length, @bitCast(prot), @bitCast(flags), fd, @intCast(offset)));
    return @as([*]align(page_align) u8, @ptrFromInt(r))[0..length];
}

pub fn munmap(mapping: []align(page_align) u8) !void {
    std.posix.munmap(mapping);
}

// ---------------------------------------------------------------------------
// Process / info / scheduling
// ---------------------------------------------------------------------------

pub fn getuid() u32 {
    return linux.getuid();
}

pub fn geteuid() u32 {
    return linux.geteuid();
}

pub fn getgid() u32 {
    return linux.getgid();
}

pub fn getegid() u32 {
    return linux.getegid();
}

pub fn getpid() fd_t {
    return linux.getpid();
}

pub fn gettid() fd_t {
    return linux.gettid();
}

/// Pin the calling thread to a single CPU (0-based).
pub fn schedSetAffinity(pid: fd_t, cpu: u32) !void {
    var set: linux.cpu_set_t = @splat(0);
    set[0] = @as(u64, 1) << @intCast(cpu & 63);
    linux.sched_setaffinity(pid, &set) catch return error.Unexpected;
}

/// Bitmask of CPUs the thread may run on (`pid = 0` = calling thread).
pub fn schedGetAffinity(pid: fd_t) !u64 {
    const set = std.posix.sched_getaffinity(pid) catch |err| switch (err) {
        error.PermissionDenied => return error.PermissionDenied,
        error.Unexpected => return error.Unexpected,
    };
    return set[0];
}

pub fn prctl(option: u32, a2: usize, a3: usize, a4: usize, a5: usize) !usize {
    return check(linux.prctl(@intCast(option), a2, a3, a4, a5));
}

pub fn exitGroup(code: u8) noreturn {
    linux.exit_group(@intCast(code));
}

/// Sleep `ms` milliseconds; retries on EINTR (the kernel leaves the remaining
/// time in `req`).
pub fn sleepMs(ms: i64) !void {
    if (ms <= 0) return;
    var req = linux.timespec{
        .sec = @divTrunc(ms, 1000),
        .nsec = @mod(ms, 1000) * 1_000_000,
    };
    while (true) {
        const r = linux.nanosleep(&req, null);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return,
            .INTR => continue,
            else => return errnoToError(e),
        }
    }
}

/// Ignore signal `sig` (SIG_IGN).
pub fn ignoreSignal(sig: u32) !void {
    const act = std.posix.Sigaction{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(@as(std.posix.SIG, @enumFromInt(sig)), &act, null);
}

/// Ignore SIGPIPE so writes to broken pipes/sockets return `error.BrokenPipe`
/// instead of killing the process.
pub fn ignoreSigpipe() !void {
    return ignoreSignal(SIG.PIPE);
}

// ---------------------------------------------------------------------------
// futex
// ---------------------------------------------------------------------------

/// Wait on `*word == expected` up to `timeout_ms` (negative waits forever).
/// Errors: `WouldBlock` if `*word != expected`, `TimedOut` on timeout.
pub fn futexWait(word: *u32, expected: u32, timeout_ms: i32) !void {
    var ts: linux.timespec = undefined;
    const t: linux.futex_param4 = .{
        .timeout = if (timeout_ms < 0) null else blk: {
            ts = .{
                .sec = @divTrunc(timeout_ms, 1000),
                .nsec = @mod(timeout_ms, 1000) * 1_000_000,
            };
            break :blk &ts;
        },
    };
    const op: linux.FUTEX_OP = .{ .cmd = .WAIT, .private = true };
    const r = linux.futex(@ptrCast(word), op, expected, t, null, 0);
    const e = linux.errno(r);
    switch (e) {
        .SUCCESS => return,
        .INTR => return error.Interrupted,
        .TIMEDOUT => return error.TimedOut,
        .AGAIN => return error.WouldBlock,
        else => return errnoToError(e),
    }
}

// ---------------------------------------------------------------------------
// Process creation / exec
// ---------------------------------------------------------------------------

pub const SIG_CHLD: u32 = 17;

/// `fork(2)`: clone(SIGCHLD, NULL, 0, 0, 0).  Returns the child pid in the
/// parent and 0 in the child.
pub fn fork() !i32 {
    const r = try check(linux.fork());
    return @intCast(r);
}

/// `execve(path, argv, envp)`; only returns on failure.
/// `argv`/`envp` must be NULL-terminated arrays of `[*:0]const u8`.
pub fn execve(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) SysError!void {
    _ = try check(linux.execve(path, argv, envp));
    return error.Unexpected;
}

/// `wait4(pid, status, options, NULL)`; retries EINTR so a transient signal
/// can never be mistaken for the child having exited.
pub fn wait4(pid: fd_t, status: ?*i32, options: u32) !fd_t {
    var dummy: i32 = 0;
    const sp: *i32 = status orelse &dummy;
    while (true) {
        const r = linux.wait4(pid, sp, options, null);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return @intCast(r),
            .INTR => continue,
            else => return errnoToError(e),
        }
    }
}
