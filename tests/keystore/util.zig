const std = @import("std");
const mem = std.mem;
const fs = std.fs;

pub fn setupTestDir(allocator: mem.Allocator) ![]const u8 {
    const test_dir = try std.fmt.allocPrint(
        allocator,
        "/tmp/keystore_test_{d}",
        .{std.time.milliTimestamp()},
    );
    try fs.makeDirAbsolute(test_dir);
    return test_dir;
}

pub fn cleanupTestDir(allocator: mem.Allocator, dir: []const u8) void {
    fs.deleteTreeAbsolute(dir) catch {};
    allocator.free(dir);
}

pub fn getTestKeyPath(allocator: mem.Allocator, dir: []const u8, name: []const u8) ![]const u8 {
    return try fs.path.join(allocator, &[_][]const u8{ dir, name });
}

pub fn countFilesInDir(dir_path: []const u8, prefix: []const u8) !usize {
    var dir = try fs.cwd().openDir(dir_path, .{ .iterate = true });
    defer dir.close();

    var count: usize = 0;
    var iter = dir.iterate();
    while (try iter.next()) |entry| {
        if (entry.kind != .file) continue;
        if (mem.startsWith(u8, entry.name, prefix)) {
            count += 1;
        }
    }
    return count;
}
