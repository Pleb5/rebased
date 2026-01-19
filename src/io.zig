// src/io.zig - User-facing input/output
const std = @import("std");

// Pick your preferred buffer size (4096 is very common)
const BUFFER_SIZE: usize = 4096;

// Store the *buffered writers* themselves (not just the .Writer interface)
pub var stdout_buf: std.io.BufferedWriter(BUFFER_SIZE, std.fs.File.Writer) = undefined;
pub var stderr_buf: std.io.BufferedWriter(BUFFER_SIZE, std.fs.File.Writer) = undefined;

// And their writer interfaces for easier printing
pub const out = stdout_buf.writer();
pub const err = stderr_buf.writer();

pub fn init() void {
    const stdout_file = std.io.getStdOut();
    stdout_buf = .{ .unbuffered_writer = stdout_file.writer() };

    const stderr_file = std.io.getStdErr();
    stderr_buf = .{ .unbuffered_writer = stderr_file.writer() };
}

pub fn flush() !void {
    try stdout_buf.flush();
    try stderr_buf.flush();
}

// Optional: convenience functions
pub fn print(comptime fmt: []const u8, args: anytype) !void {
    try out.print(fmt, args);
    try stdout_buf.flush();
}

pub fn println(comptime fmt: []const u8, args: anytype) !void {
    try out.print(fmt ++ "\n", args);
    try stdout_buf.flush();
}

pub fn eprint(comptime fmt: []const u8, args: anytype) !void {
    try err.print(fmt, args);
    try stderr_buf.flush();
}

pub fn eprintln(comptime fmt: []const u8, args: anytype) !void {
    try err.print(fmt ++ "\n", args);
    try stderr_buf.flush();
}
