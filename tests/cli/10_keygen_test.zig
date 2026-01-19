// tests/cli/10_keygen_test.zig

const std = @import("std");
const testing = std.testing;
const based = @import("based");
const TestEnv = @import("test_env.zig").TestEnv;

test "cli:10:01 generate new keypair" {
    const allocator = testing.allocator;

    var env = try TestEnv.init(allocator);
    defer env.deinit();

    // Write PIN twice (generation prompts twice)
    try env.writePin("test1234");
    try env.writePin("test1234");

    // Run: git based gen alice alice@example.com
    const exit_code = try env.runCommand(
        based.cli.commands.keys.cmdGen,
        &.{ "gen", "alice", "alice@example.com" },
    );

    try testing.expectEqual(@as(u8, 0), exit_code);

    // Verify key file exists
    const key_path = try env.config.keyPath("alice");
    defer allocator.free(key_path);

    std.fs.accessAbsolute(key_path, .{}) catch |err| {
        std.debug.print("Key file not found: {s}\n", .{key_path});
        return err;
    };
}
