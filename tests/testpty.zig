const std = @import("std");

const O_RDWR = 2;
const O_NOCTTY = 0o100;

pub extern "c" fn ptsname_r(fd: c_int, buf: [*c]u8, buflen: usize) c_int;
extern "c" fn posix_openpt(flags: c_int) c_int;
extern "c" fn grantpt(fd: c_int) c_int;
extern "c" fn unlockpt(fd: c_int) c_int;

pub fn getPtySlaveName(fd: std.posix.fd_t, buf: []u8) ![]const u8 {
    if (buf.len == 0) return error.BufferTooSmall;
    @memset(buf, 0);
    const rc = ptsname_r(@intCast(fd), buf.ptr, buf.len);
    switch (std.posix.errno(rc)) {
        .SUCCESS => {
            const len = std.mem.indexOfScalar(u8, buf, 0) orelse buf.len;
            return buf[0..len];
        },
        else => |err| return std.posix.unexpectedErrno(err),
    }
}

pub const TestPty = struct {
    master_fd: std.posix.fd_t,
    slave_fd: std.posix.fd_t,
    slave_path: []u8,
    allocator: std.mem.Allocator,

    pub fn create(allocator: std.mem.Allocator) !TestPty {
        const master_fd_c = posix_openpt(O_RDWR | O_NOCTTY);
        if (master_fd_c == -1) return error.OpenPtyFailed;
        const master_fd = @as(std.posix.fd_t, @intCast(master_fd_c));
        errdefer std.posix.close(master_fd);

        if (grantpt(master_fd_c) != 0) return error.GrantPtFailed;
        if (unlockpt(master_fd_c) != 0) return error.UnlockPtFailed;

        var pts_buf: [256]u8 = undefined;
        if (ptsname_r(master_fd_c, &pts_buf, pts_buf.len) != 0) return error.PtsNameFailed;
        const len = std.mem.indexOfScalar(u8, &pts_buf, 0) orelse pts_buf.len;
        const slave_path = try allocator.dupe(u8, pts_buf[0..len]);
        errdefer allocator.free(slave_path);

        // Open the slave for reading/writing
        const slave_fd = try std.posix.open(slave_path, .{ .ACCMODE = .RDWR }, 0);
        errdefer std.posix.close(slave_fd);

        return .{
            .master_fd = master_fd,
            .slave_fd = slave_fd,
            .slave_path = slave_path,
            .allocator = allocator,
        };
    }

    pub fn destroy(self: *TestPty) void {
        std.posix.close(self.slave_fd); // ADD THIS
        std.posix.close(self.master_fd);
        self.allocator.free(self.slave_path);
    }

    pub fn writeInput(self: *TestPty, input: []const u8) !void {
        _ = try std.posix.write(self.master_fd, input);
        _ = try std.posix.write(self.master_fd, "\n");
    }

    pub fn readOutput(self: *TestPty, allocator: std.mem.Allocator) ![]u8 {
        var output = std.ArrayList(u8).init(allocator);
        errdefer output.deinit();

        // Set non-blocking on MASTER (we read output from master)
        const flags = try std.posix.fcntl(self.master_fd, std.posix.F.GETFL, 0);
        _ = try std.posix.fcntl(self.master_fd, std.posix.F.SETFL, flags | std.posix.SOCK.NONBLOCK);

        var buf: [1024]u8 = undefined;
        while (true) {
            const n = std.posix.read(self.master_fd, &buf) catch |err| {
                if (err == error.WouldBlock) break;
                return err;
            };
            if (n == 0) break;
            try output.appendSlice(buf[0..n]);
        }

        return output.toOwnedSlice();
    }
};
