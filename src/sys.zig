//! Thin aarch64 Linux syscall layer for the CVE-2026-143466 research.
//!
//! Zig 0.17.1, no libc, raw svc via `std.os.linux.syscallN`.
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

pub const SHUT = struct {
    pub const RD: u32 = 0;
    pub const WR: u32 = 1;
    pub const RDWR: u32 = 2;
};
pub const POLL = struct {
    pub const IN: i16 = 0x1;
    pub const OUT: i16 = 0x4;
    pub const ERR: i16 = 0x8;
    pub const HUP: i16 = 0x10;
};

pub const F = struct {
    pub const GETFD: u32 = 1;
    pub const SETFD: u32 = 2;
    pub const GETFL: u32 = 3;
    pub const SETFL: u32 = 4;
    pub const SETPIPE_SZ: u32 = 1031;
    pub const GETPIPE_SZ: u32 = 1032;
};

pub const FIONREAD: u32 = 0x541b;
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

pub const MFD = struct {
    pub const CLOEXEC: u32 = 1;
    pub const ALLOW_SEALING: u32 = 2;
};

pub const CLOCK = struct {
    pub const REALTIME: u32 = 0;
    pub const MONOTONIC: u32 = 1;
    pub const BOOTTIME: u32 = 7;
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

pub const CLONE = struct {
    pub const VM: u32 = 0x100;
    pub const FS: u32 = 0x200;
    pub const FILES: u32 = 0x400;
    pub const SIGHAND: u32 = 0x800;
    pub const THREAD: u32 = 0x10000;
    pub const SYSVSEM: u32 = 0x40000;
    pub const CHILD_CLEARTID: u32 = 0x00200000;
    pub const CHILD_SETTID: u32 = 0x01000000;
};

pub const THREAD_FLAGS: u32 = CLONE.VM | CLONE.FS | CLONE.FILES | CLONE.SIGHAND |
    CLONE.THREAD | CLONE.SYSVSEM | CLONE.CHILD_CLEARTID | CLONE.CHILD_SETTID;

pub const SYSLOG = struct {
    pub const READ_ALL: u32 = 3;
    pub const READ_CLEAR: u32 = 4;
    pub const SIZE_BUFFER: u32 = 10;
};

pub const PR = struct {
    pub const GET_DUMPABLE: u32 = 3;
    pub const SET_DUMPABLE: u32 = 4;
    pub const SET_NAME: u32 = 15;
    pub const SET_NO_NEW_PRIVS: u32 = 38;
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

pub const Linger = extern struct { onoff: i32, linger: i32 };
pub const Timeval = extern struct { sec: i64, usec: i64 };
pub const Timespec = extern struct { sec: i64, nsec: i64 };
pub const RLimit = extern struct { cur: u64, max: u64 };
pub const PollFd = extern struct { fd: fd_t, events: i16, revents: i16 };

/// Transport address for the error-address methods (cmsg / msg_name).
pub const SockaddrUn = extern struct { family: u16, path: [108]u8 };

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

pub fn in6Loopback() [16]u8 {
    var addr: [16]u8 = @splat(0);
    addr[15] = 1;
    return addr;
}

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
    _ = linux.syscall1(.close, fdArg(fd));
}

pub fn open(path: [*:0]const u8, flags: u32, mode: u32) !fd_t {
    return openat(AT_FDCWD, path, flags, mode);
}

pub fn openat(dirfd: fd_t, path: [*:0]const u8, flags: u32, mode: u32) !fd_t {
    const r = try check(linux.syscall4(.openat, fdArg(dirfd), @intFromPtr(path), flags, mode));
    return @intCast(r);
}

/// Single `read`; retries `EINTR`.  Returns 0 on EOF.  May return a short read.
pub fn read(fd: fd_t, buf: []u8) !usize {
    if (buf.len == 0) return 0;
    while (true) {
        const r = linux.syscall3(.read, fdArg(fd), @intFromPtr(buf.ptr), buf.len);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return r,
            .INTR => continue,
            else => {
                return errnoToError(e);
            },
        }
    }
}

/// Single `write`; retries `EINTR`.  May return a short write.
/// Note: a pipe/socket write can raise SIGPIPE unless `ignoreSigpipe()` was
/// called (or `send(..., MSG.NOSIGNAL)` is used).
pub fn write(fd: fd_t, buf: []const u8) !usize {
    if (buf.len == 0) return 0;
    while (true) {
        const r = linux.syscall3(.write, fdArg(fd), @intFromPtr(buf.ptr), buf.len);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return r,
            .INTR => continue,
            else => {
                return errnoToError(e);
            },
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

/// Read until `buf` is full or EOF; returns bytes actually read.
pub fn readAll(fd: fd_t, buf: []u8) !usize {
    var off: usize = 0;
    while (off < buf.len) {
        const n = try read(fd, buf[off..]);
        if (n == 0) break;
        off += n;
    }
    return off;
}

pub fn pread(fd: fd_t, buf: []u8, offset: u64) !usize {
    if (buf.len == 0) return 0;
    while (true) {
        const r = linux.syscall4(.pread64, fdArg(fd), @intFromPtr(buf.ptr), buf.len, offset);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return r,
            .INTR => continue,
            else => {
                return errnoToError(e);
            },
        }
    }
}

pub fn pwrite(fd: fd_t, buf: []const u8, offset: u64) !usize {
    if (buf.len == 0) return 0;
    while (true) {
        const r = linux.syscall4(.pwrite64, fdArg(fd), @intFromPtr(buf.ptr), buf.len, offset);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return r,
            .INTR => continue,
            else => {
                return errnoToError(e);
            },
        }
    }
}

pub fn lseek(fd: fd_t, offset: i64, whence: u32) !u64 {
    const r = try check(linux.syscall3(.lseek, fdArg(fd), @bitCast(offset), whence));
    return @intCast(r);
}

pub fn ftruncate(fd: fd_t, length: u64) !void {
    _ = try check(linux.syscall2(.ftruncate, fdArg(fd), length));
}

pub fn dup(fd: fd_t) !fd_t {
    const r = try check(linux.syscall1(.dup, fdArg(fd)));
    return @intCast(r);
}

/// POSIX `dup2` semantics; uses `dup3` since aarch64 has no `dup2`.
pub fn dup2(old_fd: fd_t, new_fd: fd_t) !fd_t {
    if (old_fd == new_fd) return old_fd;
    const r = try check(linux.syscall3(.dup3, fdArg(old_fd), fdArg(new_fd), 0));
    return @intCast(r);
}

/// `pipe2(flags)`; `flags` may contain `O.NONBLOCK | O.CLOEXEC`.
/// Returns `{ .a = read end, .b = write end }`.
pub fn pipe2(flags: u32) !FdPair {
    var fds: [2]fd_t = undefined;
    _ = try check(linux.syscall2(.pipe2, @intFromPtr(&fds), flags));
    return .{ .a = fds[0], .b = fds[1] };
}

pub fn memfdCreate(name: [*:0]const u8, flags: u32) !fd_t {
    const r = try check(linux.syscall2(.memfd_create, @intFromPtr(name), flags));
    return @intCast(r);
}

pub fn finitModule(fd: fd_t, params: ?[*:0]const u8, flags: u32) !void {
    const p: usize = if (params) |x| @intFromPtr(x) else 0;
    _ = try check(linux.syscall3(.finit_module, fdArg(fd), p, flags));
}

pub fn mkdir(path: [*:0]const u8, mode: u32) !void {
    _ = try check(linux.syscall3(.mkdirat, fdArg(AT_FDCWD), @intFromPtr(path), mode));
}

pub fn unlink(path: [*:0]const u8) !void {
    _ = try check(linux.syscall3(.unlinkat, fdArg(AT_FDCWD), @intFromPtr(path), 0));
}

pub fn ioctl(fd: fd_t, request: u32, arg: usize) !usize {
    return check(linux.syscall3(.ioctl, fdArg(fd), request, arg));
}

pub fn fcntl(fd: fd_t, cmd: u32, arg: usize) !usize {
    return check(linux.syscall3(.fcntl, fdArg(fd), cmd, arg));
}

/// Number of bytes readable without blocking (FIONREAD).
pub fn fionread(fd: fd_t) !i32 {
    var v: i32 = 0;
    _ = try check(linux.syscall3(.ioctl, fdArg(fd), FIONREAD, @intFromPtr(&v)));
    return v;
}

pub fn fgetPipeSize(fd: fd_t) !i32 {
    const r = try check(linux.syscall3(.fcntl, fdArg(fd), F.GETPIPE_SZ, 0));
    return @intCast(r);
}

pub fn fsetPipeSize(fd: fd_t, size: u32) !i32 {
    const r = try check(linux.syscall3(.fcntl, fdArg(fd), F.SETPIPE_SZ, size));
    return @intCast(r);
}

/// prlimit64(pid=0) query for the calling process.
pub fn getrlimit(resource: u32) !RLimit {
    var lim: RLimit = undefined;
    _ = try check(linux.syscall4(.prlimit64, 0, resource, 0, @intFromPtr(&lim)));
    return lim;
}

pub fn setrlimit(resource: u32, lim: RLimit) !void {
    _ = try check(linux.syscall4(.prlimit64, 0, resource, @intFromPtr(&lim), 0));
}

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

pub fn socket(domain: u32, socket_type: u32, protocol: u32) !fd_t {
    const r = try check(linux.syscall3(.socket, domain, socket_type, protocol));
    return @intCast(r);
}

pub fn socketpair(domain: u32, socket_type: u32, protocol: u32) !FdPair {
    var fds: [2]fd_t = undefined;
    _ = try check(linux.syscall4(.socketpair, domain, socket_type, protocol, @intFromPtr(&fds)));
    return .{ .a = fds[0], .b = fds[1] };
}

/// `addr` is a pointer to a `Sockaddr` / `SockaddrIn` / `SockaddrIn6`.
pub fn bind(fd: fd_t, addr: anytype) !void {
    const T = @TypeOf(addr.*);
    _ = try check(linux.syscall3(.bind, fdArg(fd), @intFromPtr(addr), @sizeOf(T)));
}

pub fn listen(fd: fd_t, backlog: u32) !void {
    _ = try check(linux.syscall2(.listen, fdArg(fd), backlog));
}

pub fn accept(fd: fd_t) !fd_t {
    return accept4(fd, 0);
}

pub fn accept4(fd: fd_t, flags: u32) !fd_t {
    const r = try check(linux.syscall4(.accept4, fdArg(fd), 0, 0, flags));
    return @intCast(r);
}

/// `addr` is a pointer to a `Sockaddr` / `SockaddrIn` / `SockaddrIn6`.
pub fn connect(fd: fd_t, addr: anytype) !void {
    const T = @TypeOf(addr.*);
    _ = try check(linux.syscall3(.connect, fdArg(fd), @intFromPtr(addr), @sizeOf(T)));
}

/// Returns the bound local address (full 128-byte storage; inspect `family`).
pub fn getsockname(fd: fd_t) !Sockaddr {
    var sa = Sockaddr{ .family = 0, .data = @splat(0) };
    var len: u32 = @sizeOf(Sockaddr);
    _ = try check(linux.syscall3(.getsockname, fdArg(fd), @intFromPtr(&sa), @intFromPtr(&len)));
    return sa;
}

pub fn getpeername(fd: fd_t) !Sockaddr {
    var sa = Sockaddr{ .family = 0, .data = @splat(0) };
    var len: u32 = @sizeOf(Sockaddr);
    _ = try check(linux.syscall3(.getpeername, fdArg(fd), @intFromPtr(&sa), @intFromPtr(&len)));
    return sa;
}

/// `value` is a pointer to the option value (e.g. `&val` for an i32).
pub fn setsockopt(fd: fd_t, level: u32, opt: u32, value: anytype) !void {
    const T = @TypeOf(value.*);
    _ = try check(linux.syscall5(.setsockopt, fdArg(fd), level, opt, @intFromPtr(value), @sizeOf(T)));
}

pub fn setsockoptInt(fd: fd_t, level: u32, opt: u32, value: i32) !void {
    var v = value;
    return setsockopt(fd, level, opt, &v);
}

/// Reads an integer socket option into a slice `buf`; returns actual length.
pub fn getsockopt(fd: fd_t, level: u32, opt: u32, buf: []u8) !u32 {
    var len: u32 = @intCast(buf.len);
    _ = try check(linux.syscall5(.getsockopt, fdArg(fd), level, opt, @intFromPtr(buf.ptr), @intFromPtr(&len)));
    return len;
}

pub fn getsockoptInt(fd: fd_t, level: u32, opt: u32) !i32 {
    var v: i32 = 0;
    const n = try getsockopt(fd, level, opt, @as([*]u8, @ptrCast(&v))[0..@sizeOf(i32)]);
    if (n != @sizeOf(i32)) return error.Unexpected;
    return v;
}

pub fn shutdown(fd: fd_t, how: u32) !void {
    _ = try check(linux.syscall2(.shutdown, fdArg(fd), how));
}

/// aarch64 has no `send`/`recv` syscalls; these wrap `sendto`/`recvfrom`
/// with a null address.
pub fn send(fd: fd_t, buf: []const u8, flags: u32) !usize {
    return sendto(fd, buf, flags, null, 0);
}

pub fn sendto(fd: fd_t, buf: []const u8, flags: u32, addr: ?*const anyopaque, addrlen: u32) !usize {
    const ap: usize = if (addr) |p| @intFromPtr(p) else 0;
    const r = try check(linux.syscall6(.sendto, fdArg(fd), @intFromPtr(buf.ptr), buf.len, flags, ap, addrlen));
    return r;
}

pub fn recv(fd: fd_t, buf: []u8, flags: u32) !usize {
    return recvfrom(fd, buf, flags, null, null);
}

pub fn recvfrom(fd: fd_t, buf: []u8, flags: u32, addr: ?*Sockaddr, addrlen: ?*u32) !usize {
    const ap: usize = if (addr) |p| @intFromPtr(p) else 0;
    const lp: usize = if (addrlen) |p| @intFromPtr(p) else 0;
    const r = try check(linux.syscall6(.recvfrom, fdArg(fd), @intFromPtr(buf.ptr), buf.len, flags, ap, lp));
    return r;
}

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

/// Anonymous/file `mmap`; returns a page-aligned slice on success.
pub fn mmap(length: usize, prot: u32, flags: u32, fd: fd_t, offset: usize) ![]align(page_align) u8 {
    if (length == 0) return error.InvalidArgument;
    const r = try check(linux.syscall6(.mmap, 0, length, prot, flags, fdArg(fd), offset));
    return @as([*]align(page_align) u8, @ptrFromInt(r))[0..length];
}

pub fn munmap(mapping: []align(page_align) u8) !void {
    _ = try check(linux.syscall2(.munmap, @intFromPtr(mapping.ptr), mapping.len));
}

pub fn mprotect(mapping: []align(page_align) const u8, prot: u32) !void {
    _ = try check(linux.syscall3(.mprotect, @intFromPtr(mapping.ptr), mapping.len, prot));
}

// ---------------------------------------------------------------------------
// Process / info / scheduling
// ---------------------------------------------------------------------------

pub fn getuid() u32 {
    return @intCast(linux.syscall0(.getuid));
}

pub fn geteuid() u32 {
    return @intCast(linux.syscall0(.geteuid));
}

pub fn getgid() u32 {
    return @intCast(linux.syscall0(.getgid));
}

pub fn getegid() u32 {
    return @intCast(linux.syscall0(.getegid));
}

pub fn getpid() fd_t {
    return @intCast(linux.syscall0(.getpid));
}

pub fn gettid() fd_t {
    return @intCast(linux.syscall0(.gettid));
}

pub fn schedYield() void {
    _ = linux.syscall0(.sched_yield);
}

/// Pin the calling thread to a single CPU (0-based).
pub fn schedSetAffinity(pid: fd_t, cpu: u32) !void {
    var mask: u64 = @as(u64, 1) << @intCast(cpu & 63);
    _ = try check(linux.syscall3(.sched_setaffinity, fdArg(pid), @sizeOf(u64), @intFromPtr(&mask)));
}

/// Bitmask of CPUs the thread may run on (`pid = 0` = calling thread).
pub fn schedGetAffinity(pid: fd_t) !u64 {
    var mask: u64 = 0;
    _ = try check(linux.syscall3(.sched_getaffinity, fdArg(pid), @sizeOf(u64), @intFromPtr(&mask)));
    return mask;
}

pub fn kill(pid: fd_t, sig: u32) !void {
    _ = try check(linux.syscall2(.kill, fdArg(pid), sig));
}

pub fn tgkill(tgid: fd_t, tid: fd_t, sig: u32) !void {
    _ = try check(linux.syscall3(.tgkill, fdArg(tgid), fdArg(tid), sig));
}

pub fn prctl(option: u32, a2: usize, a3: usize, a4: usize, a5: usize) !usize {
    return check(linux.syscall5(.prctl, option, a2, a3, a4, a5));
}

/// Set the calling thread's comm name (max 15 bytes, truncated silently).
pub fn setThreadName(name: []const u8) void {
    var buf: [16]u8 = @splat(0);
    const n = @min(name.len, buf.len - 1);
    @memcpy(buf[0..n], name[0..n]);
    _ = linux.syscall5(.prctl, PR.SET_NAME, @intFromPtr(&buf), 0, 0, 0);
}

pub fn exitGroup(code: u8) noreturn {
    _ = linux.syscall1(.exit_group, code);
    unreachable;
}

pub fn clockGettimeMs(clock_id: u32) !i64 {
    var ts: Timespec = undefined;
    _ = try check(linux.syscall2(.clock_gettime, clock_id, @intFromPtr(&ts)));
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

pub fn monotonicMs() !i64 {
    return clockGettimeMs(CLOCK.MONOTONIC);
}

/// Sleep `ms` milliseconds; retries on EINTR (the kernel leaves the remaining
/// time in `req`).
pub fn sleepMs(ms: i64) !void {
    if (ms <= 0) return;
    var req = Timespec{
        .sec = @divTrunc(ms, 1000),
        .nsec = @mod(ms, 1000) * 1_000_000,
    };
    while (true) {
        const r = linux.syscall2(.nanosleep, @intFromPtr(&req), 0);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return,
            .INTR => continue,
            else => {
                return errnoToError(e);
            },
        }
    }
}

/// Ignore signal `sig` (SIG_IGN).
pub fn ignoreSignal(sig: u32) !void {
    const KernelSigaction = extern struct {
        handler: usize,
        flags: u64,
        restorer: usize,
        mask: u64,
    };
    const act = KernelSigaction{ .handler = 1, .flags = 0, .restorer = 0, .mask = 0 };
    _ = try check(linux.syscall4(.rt_sigaction, sig, @intFromPtr(&act), 0, 8));
}

/// Ignore SIGPIPE so writes to broken pipes/sockets return `error.BrokenPipe`
/// instead of killing the process.
pub fn ignoreSigpipe() !void {
    const KernelSigaction = extern struct {
        handler: usize,
        flags: u64,
        restorer: usize,
        mask: u64,
    };
    const act = KernelSigaction{ .handler = 1, .flags = 0, .restorer = 0, .mask = 0 }; // SIG_IGN
    _ = try check(linux.syscall4(.rt_sigaction, SIG.PIPE, @intFromPtr(&act), 0, 8));
}

/// Equivalent of `syslog(2, type, buf, len)` for kmsg reads; `action` is one
/// of `SYSLOG.*`.
pub fn syslog(action: u32, buf: []u8) !usize {
    const r = try check(linux.syscall3(.syslog, action, @intFromPtr(buf.ptr), buf.len));
    return r;
}

pub fn syslogReadAll(buf: []u8) !usize {
    return syslog(SYSLOG.READ_ALL, buf);
}

// ---------------------------------------------------------------------------
// poll / futex
// ---------------------------------------------------------------------------

/// `ppoll`; timeout < 0 waits forever.  Returns number of ready fds.
pub fn poll(fds: []PollFd, timeout_ms: i32) !usize {
    var ts: Timespec = undefined;
    const ts_ptr: usize = if (timeout_ms < 0) 0 else blk: {
        ts = .{
            .sec = @divTrunc(timeout_ms, 1000),
            .nsec = @mod(timeout_ms, 1000) * 1_000_000,
        };
        break :blk @intFromPtr(&ts);
    };
    const r = try check(linux.syscall5(.ppoll, @intFromPtr(fds.ptr), fds.len, ts_ptr, 0, 8));
    return r;
}

/// Wait on `*word == expected` up to `timeout_ms` (negative waits forever).
/// Errors: `WouldBlock` if `*word != expected`, `TimedOut` on timeout.
pub fn futexWait(word: *u32, expected: u32, timeout_ms: i32) !void {
    var ts: Timespec = undefined;
    const ts_ptr: usize = if (timeout_ms < 0) 0 else blk: {
        ts = .{
            .sec = @divTrunc(timeout_ms, 1000),
            .nsec = @mod(timeout_ms, 1000) * 1_000_000,
        };
        break :blk @intFromPtr(&ts);
    };
    _ = try check(linux.syscall6(.futex, @intFromPtr(word), FUTEX.WAIT_PRIVATE, expected, ts_ptr, 0, 0));
}

/// Wake up to `count` waiters on `word`; returns the number woken.
pub fn futexWake(word: *u32, count: u32) !u32 {
    const r = try check(linux.syscall6(.futex, @intFromPtr(word), FUTEX.WAKE_PRIVATE, count, 0, 0, 0));
    return @intCast(r);
}

// ---------------------------------------------------------------------------
// Threads (clone + mmap stack + futex join)
// ---------------------------------------------------------------------------

pub const Thread = struct {
    tid: fd_t,
    stack: []align(page_align) u8,
    /// Word the kernel clears and futex-wakes on thread exit (CLONE_CHILD_CLEARTID).
    ctid: *i32,
};

const THREAD_STACK: usize = 512 * 1024;

/// Spawn a thread running `func(arg)`.  The caller must `join(t, ...)` before
/// any argument structure referenced by `arg` goes out of scope.
pub fn spawn(func: *const fn (arg: usize) callconv(.c) u8, arg: usize) !Thread {
    const stack = try mmap(THREAD_STACK, PROT.READ | PROT.WRITE, MAP.PRIVATE | MAP.ANONYMOUS, -1, 0);
    errdefer munmap(stack) catch {};

    const base: [*]u8 = stack.ptr;
    const ctid: *i32 = @ptrCast(@alignCast(base));
    // Non-zero "still running" sentinel.  CLONE_CHILD_CLEARTID makes the
    // kernel store 0 here and futex-wake on exit, so setting this to 1 (not
    // the child tid) closes the race where join() observes 0 before the
    // child has even been scheduled to write CLONE_CHILD_SETTID.
    ctid.* = 1;

    const top = @intFromPtr(base) + stack.len;
    const r = linux.clone(func, top, THREAD_FLAGS, arg, null, 0, ctid);
    const e = linux.errno(r);
    if (e != .SUCCESS) {
        return errnoToError(e);
    }
    return .{ .tid = @intCast(r), .stack = stack, .ctid = ctid };
}

/// Wait for the thread's ctid to clear (kernel does this on exit), then unmap
/// its stack.  Returns false if `timeout_ms` elapsed (the stack is then kept
/// mapped on purpose, because the thread may still be using it).
pub fn join(t: Thread, timeout_ms: i64) bool {
    var waited: i64 = 0;
    const w: *u32 = @ptrCast(t.ctid);
    while (true) {
        const cur = @atomicLoad(i32, t.ctid, .acquire);
        if (cur == 0) break;
        futexWait(w, @intCast(cur), 10) catch {};
        waited += 10;
        if (waited >= timeout_ms) return false;
    }
    munmap(t.stack) catch {};
    return true;
}

// ---------------------------------------------------------------------------
// Process creation / exec (added for the 143466 chain)
// ---------------------------------------------------------------------------

pub const SIG_CHLD: u32 = 17;

/// `fork(2)`: clone(SIGCHLD, NULL, 0, 0, 0).  Returns the child pid in the
/// parent and 0 in the child.
pub fn fork() !i32 {
    const r = try check(linux.syscall5(.clone, SIG_CHLD, 0, 0, 0, 0));
    return @intCast(r);
}

/// `execve(path, argv, envp)`; only returns on failure.
/// `argv`/`envp` must be NULL-terminated arrays of `[*:0]const u8`.
pub fn execve(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) SysError!void {
    _ = try check(linux.syscall3(.execve, @intFromPtr(path), @intFromPtr(argv), @intFromPtr(envp)));
    return error.Unexpected;
}

/// `wait4(pid, status, options, NULL)`.
pub fn wait4(pid: fd_t, status: ?*i32, options: u32) !fd_t {
    const sp: usize = if (status) |p| @intFromPtr(p) else 0;
    const r = try check(linux.syscall4(.wait4, fdArg(pid), sp, options, 0));
    return @intCast(r);
}
