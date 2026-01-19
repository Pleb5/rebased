const std = @import("std");
const testing = std.testing;
const fs = std.fs;
const mem = std.mem;
const builtin = @import("builtin");

const based = @import("based");
const config = based.config;
const Config = config.Config;

const t = testing;

// ──────────────────────────────────────────────────────────────────────────────
// Test Helpers
// ──────────────────────────────────────────────────────────────────────────────

const TmpDir = struct {
    path: []const u8,
    dir: fs.Dir,
    allocator: mem.Allocator,

    fn init(allocator: mem.Allocator) !TmpDir {
        const tmp_path = "zig-cache/tmp-test-based";
        try fs.cwd().makePath(tmp_path);

        var buf: [fs.max_path_bytes]u8 = undefined;
        const full_path = try fs.cwd().realpath(tmp_path, &buf);
        const owned_path = try allocator.dupe(u8, full_path);

        const dir = try fs.cwd().openDir(tmp_path, .{ .iterate = true });

        return TmpDir{
            .path = owned_path,
            .dir = dir,
            .allocator = allocator,
        };
    }

    fn deinit(self: *TmpDir) void {
        self.dir.close();
        self.allocator.free(self.path);
    }

    fn cleanup(self: *TmpDir) !void {
        // Remove .based directory if it exists
        self.dir.deleteTree(".based") catch |err| {
            if (err != error.FileNotFound) return err;
        };
    }
};

// ──────────────────────────────────────────────────────────────────────────────
// Basic Configuration Tests
// ──────────────────────────────────────────────────────────────────────────────

test "ut:conf:01 config: creates default config when missing" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    // Verify paths are set correctly
    try t.expect(mem.endsWith(u8, cfg.based_dir, ".based"));
    try t.expect(mem.endsWith(u8, cfg.config_path, "config.toml"));

    // Verify default relays are loaded
    try t.expect(cfg.write_relays.len > 0);
    try t.expect(mem.indexOf(u8, cfg.write_relays[0], "wss://") != null);

    // Verify default blossom endpoints are loaded
    try t.expect(cfg.blossom_endpoints.len > 0);
    try t.expect(mem.indexOf(u8, cfg.blossom_endpoints[0], "https://") != null);

    // Verify config file was actually created
    const file = try fs.cwd().openFile(cfg.config_path, .{});
    defer file.close();
}

test "ut:conf:02 config: loads custom relays from config file" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    // Create .based directory
    try tmp.dir.makeDir(".based");

    // Write custom config
    const custom_config =
        \\[relays]
        \\write = ["wss://custom1.example.com", "wss://custom2.example.com"]
        \\
        \\[blossom]
        \\endpoints = ["https://blossom.example.com/upload"]
        \\
    ;

    var config_dir = try tmp.dir.openDir(".based", .{});
    defer config_dir.close();

    var config_file = try config_dir.createFile("config.toml", .{});
    defer config_file.close();
    try config_file.writeAll(custom_config);

    // Load and verify
    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    try t.expectEqual(@as(usize, 2), cfg.write_relays.len);
    try t.expectEqualStrings("wss://custom1.example.com", cfg.write_relays[0]);
    try t.expectEqualStrings("wss://custom2.example.com", cfg.write_relays[1]);

    try t.expectEqual(@as(usize, 1), cfg.blossom_endpoints.len);
    try t.expectEqualStrings("https://blossom.example.com/upload", cfg.blossom_endpoints[0]);
}

test "ut:conf:03 config: falls back to defaults for missing sections" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    // Create .based directory with empty config
    try tmp.dir.makeDir(".based");

    var config_dir = try tmp.dir.openDir(".based", .{});
    defer config_dir.close();

    var config_file = try config_dir.createFile("config.toml", .{});
    defer config_file.close();
    try config_file.writeAll("# Empty config\n");

    // Load and verify defaults are used
    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    try t.expect(cfg.write_relays.len > 0);
    try t.expect(cfg.blossom_endpoints.len > 0);
}

test "ut:conf:04 config: falls back to defaults for missing relay array" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    try tmp.dir.makeDir(".based");

    var config_dir = try tmp.dir.openDir(".based", .{});
    defer config_dir.close();

    const partial_config =
        \\[blossom]
        \\endpoints = ["https://custom.example.com/upload"]
        \\
    ;

    var config_file = try config_dir.createFile("config.toml", .{});
    defer config_file.close();
    try config_file.writeAll(partial_config);

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    // Should use default relays
    try t.expect(cfg.write_relays.len > 0);
    // Should use custom blossom
    try t.expectEqual(@as(usize, 1), cfg.blossom_endpoints.len);
    try t.expectEqualStrings("https://custom.example.com/upload", cfg.blossom_endpoints[0]);
}

// ──────────────────────────────────────────────────────────────────────────────
// Path Helper Tests
// ──────────────────────────────────────────────────────────────────────────────

test "ut:conf:05 config: keyPath generates correct paths" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    {
        const key_path = try cfg.keyPath("nsec");
        defer t.allocator.free(key_path);
        try t.expect(mem.endsWith(u8, key_path, ".based/nsec.dat"));
        try t.expect(mem.indexOf(u8, key_path, tmp.path) == 0);
    }

    {
        const key_path = try cfg.keyPath("testkey");
        defer t.allocator.free(key_path);
        try t.expect(mem.endsWith(u8, key_path, ".based/testkey.dat"));
    }
}

test "ut:conf:06 config: socketPath generates correct path" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    const sock_path = try cfg.socketPath();
    defer t.allocator.free(sock_path);

    try t.expect(mem.endsWith(u8, sock_path, ".based/agent.sock"));
    try t.expect(mem.indexOf(u8, sock_path, tmp.path) == 0);
}

test "ut:conf:07 config: allowedPath generates correct path" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    const allowed_path = try cfg.allowedPath();
    defer t.allocator.free(allowed_path);

    try t.expect(mem.endsWith(u8, allowed_path, ".based/allowed"));
    try t.expect(mem.indexOf(u8, allowed_path, tmp.path) == 0);
}

test "ut:conf:08 config: broadcastsDir returns correct directory name" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    try t.expectEqualStrings("broadcasts", cfg.broadcastsDir());
}

test "ut:conf:09 config: repoCardPath returns correct filename" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    try t.expectEqualStrings("based-repo.json", cfg.repoCardPath());
}

// ──────────────────────────────────────────────────────────────────────────────
// Permission Tests (Unix-like systems only)
// ──────────────────────────────────────────────────────────────────────────────

test "ut:conf:10 config: creates .based directory with correct permissions" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    // Verify .based directory has 0700 permissions
    var based_dir = try fs.cwd().openDir(cfg.based_dir, .{});
    defer based_dir.close();

    const stat = try based_dir.stat();
    const mode = stat.mode & 0o777;
    try t.expectEqual(@as(u32, 0o700), mode);
}

test "ut:conf:11 config: creates config.toml with correct permissions" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    var cfg = try Config.load(t.allocator, tmp.path);
    defer cfg.deinit();

    // Verify config.toml has 0600 permissions
    const file = try fs.cwd().openFile(cfg.config_path, .{});
    defer file.close();

    const stat = try file.stat();
    const mode = stat.mode & 0o777;
    try t.expectEqual(@as(u32, 0o600), mode);
}

// ──────────────────────────────────────────────────────────────────────────────
// Edge Cases & Error Handling
// ──────────────────────────────────────────────────────────────────────────────

test "ut:conf:12 config: handles malformed TOML gracefully" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    try tmp.dir.makeDir(".based");

    var config_dir = try tmp.dir.openDir(".based", .{});
    defer config_dir.close();

    const bad_toml = "[relays\nthis is not valid toml";

    var config_file = try config_dir.createFile("config.toml", .{});
    defer config_file.close();
    try config_file.writeAll(bad_toml);

    // Should return an error, not crash
    const result = Config.load(t.allocator, tmp.path);
    try t.expectError(error.UnexpectedCharacter, result);
}

test "ut:conf:13 config: multiple load/deinit cycles work correctly" {
    var tmp = try TmpDir.init(t.allocator);
    defer tmp.deinit();
    defer tmp.cleanup() catch {};

    // First load
    {
        var cfg = try Config.load(t.allocator, tmp.path);
        defer cfg.deinit();
        try t.expect(cfg.write_relays.len > 0);
    }

    // Second load should work
    {
        var cfg = try Config.load(t.allocator, tmp.path);
        defer cfg.deinit();
        try t.expect(cfg.write_relays.len > 0);
    }

    // Third load should still work
    {
        var cfg = try Config.load(t.allocator, tmp.path);
        defer cfg.deinit();
        try t.expect(cfg.write_relays.len > 0);
    }
}
