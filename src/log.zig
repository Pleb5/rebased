// src/log.zig
const std = @import("std");

var log_file: ?std.fs.File = null;

/// Creates, or re-opens, the log file in append mode
pub fn setFile(path: []const u8) !void {
    closeFile();

    const file = try std.fs.cwd().createFile(path, .{
        .mode = 0o666,
        .lock = .shared,
        .truncate = false,
    });
    try file.seekFromEnd(0);

    log_file = file;
}

pub fn closeFile() void {
    if (log_file) |file| {
        file.close();
        log_file = null;
    }
}

pub fn logFn(
    comptime level: std.log.Level,
    comptime scope: @TypeOf(.enum_literal),
    comptime format: []const u8,
    args: anytype,
) void {
    if (log_file) |file| {
        const writer = file.writer();
        writer.print("[{s}] ", .{@tagName(level)}) catch return;

        if (scope != .default) {
            writer.print("({s}) ", .{@tagName(scope)}) catch return;
        }

        writer.print(format ++ "\n", args) catch |err| {
            std.debug.print("LOG WRITE FAILED: {}\n", .{err});
        };
    } else {
        std.log.defaultLog(level, scope, format, args);
    }
}
