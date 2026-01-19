// src/cutil.zig
// Collection of c interop helpers.

const std = @import("std");
const posix = std.posix;

pub extern "c" fn mlock(addr: *const anyopaque, len: usize) c_int;
pub extern "c" fn munlock(addr: *const anyopaque, len: usize) c_int;
pub extern "c" fn madvise(addr: *const anyopaque, len: usize, advice: c_int) c_int;
pub extern "c" fn setrlimit(resource: c_int, rlim: *const rlimit) c_int;

pub const rlimit = extern struct {
    rlim_cur: u64, // soft limit
    rlim_max: u64, // hard limit
};

pub const RLIMIT_CORE: c_int = 4;
pub const MADV_ZERO_WIRED_PAGES: c_int = 4;

extern "c" fn setsid() std.c.pid_t;

pub fn setSid() !posix.pid_t {
    const rc = setsid();
    switch (posix.errno(rc)) {
        .SUCCESS => return @intCast(rc),
        .PERM => return error.PermissionDenied,
        else => |err| return posix.unexpectedErrno(err),
    }
}

extern "c" fn ttyname_r(fd: posix.fd_t, buf: [*c]u8, buflen: usize) c_int;

pub fn getTtyName(
    allocator: std.mem.Allocator,
    fd: posix.fd_t,
) ![]const u8 {
    var buf: [posix.PATH_MAX]u8 = undefined;

    const rc = ttyname_r(fd, &buf, buf.len);
    if (rc != 0) {
        const errno = posix.errno(-1);
        return switch (errno) {
            .BADF => error.NotATty,
            .INVAL => error.InvalidArgument,
            .RANGE => error.NameTooLong,
            else => posix.unexpectedErrno(errno),
        };
    }

    // Find null terminator
    const len = std.mem.indexOfScalar(u8, &buf, 0) orelse buf.len;
    return try allocator.dupe(u8, buf[0..len]);
}
