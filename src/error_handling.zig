const std = @import("std");

// Global error state
var g_last_error: ?[]const u8 = null;
var g_error_buf: [512]u8 = undefined;

pub fn setError(comptime fmt: []const u8, args: anytype) void {
    const msg = std.fmt.bufPrint(&g_error_buf, fmt, args) catch "Error formatting error message";
    g_last_error = msg;
}

pub fn clearError() void {
    g_last_error = null;
}

pub fn getLastError() ?[]const u8 {
    return g_last_error;
}

pub fn hasError() bool {
    return g_last_error != null;
}
