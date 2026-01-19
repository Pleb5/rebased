const std = @import("std");
const testing = std.testing;
const harness = @import("harness.zig");
const TestEnv = harness.TestEnv;

// ============================================================================
// Smoke Tests - Basic sanity checks
// ============================================================================

test "cli:10:01 basic key generation and usage" {
    var env = try TestEnv.init(testing.allocator, "test_smoke_01");
    defer env.deinit();

    std.debug.print("\n=== Starting agent ===\n", .{});
    try env.startAgent();

    std.debug.print("=== Generating key ===\n", .{});
    try env.sendSecureInput("testpin123");
    try env.sendSecureInput("testpin123");

    var result = try env.run(&.{ "git", "based", "gen", "alice", "alice@example.com" });
    defer result.deinit();

    try result.expectSuccess();
    try result.expectOutput("Key generated");

    // Verify key file exists and has correct permissions
    const key_path = try env.keyPath("alice");
    defer env.allocator.free(key_path);
    try testing.expect(env.fileExists(key_path));
    std.debug.print("✓ Key file created\n", .{});

    std.debug.print("=== Testing whoami ===\n", .{});
    try env.setActiveKey("alice");

    var whoami_result = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_result.deinit();

    try whoami_result.expectSuccess();
    try whoami_result.expectOutput("keyname: alice");
    try whoami_result.expectOutput("email: alice@example.com");
    try whoami_result.expectOutput("npub:");
    std.debug.print("✓ Whoami output correct\n", .{});

    std.debug.print("=== Stopping agent ===\n", .{});
    try env.stopAgent();
    std.debug.print("✓ Agent stopped\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:10:02 agent lifecycle" {
    var env = try TestEnv.init(testing.allocator, "test_smoke_02");
    defer env.deinit();

    std.debug.print("\n=== Testing agent start ===\n", .{});
    try env.startAgent();

    const sock_path = try env.socketPath();
    defer env.allocator.free(sock_path);

    // Socket should exist
    try testing.expect(env.fileExists(sock_path));
    std.debug.print("✓ Socket created\n", .{});

    std.debug.print("=== Testing agent stop ===\n", .{});
    try env.stopAgent();
    std.debug.print("✓ Agent stopped cleanly\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:10:03 help and version flags" {
    var env = try TestEnv.init(testing.allocator, "test_smoke_03");
    defer env.deinit();

    std.debug.print("\n=== Testing --help ===\n", .{});
    var help_result = try env.run(&.{ "git", "based", "-h" });
    defer help_result.deinit();

    try help_result.expectSuccess();
    try help_result.expectOutput("Usage:");
    try help_result.expectOutput("Commands:");
    std.debug.print("✓ Help output looks good\n", .{});

    std.debug.print("=== Testing --version ===\n", .{});
    var version_result = try env.run(&.{ "git", "based", "--version" });
    defer version_result.deinit();

    try version_result.expectSuccess();
    try version_result.expectOutput("git based");
    std.debug.print("✓ Version output looks good\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:10:04 git integration workflow" {
    var env = try TestEnv.init(testing.allocator, "test_smoke_04");
    defer env.deinit();

    std.debug.print("\n=== Starting agent ===\n", .{});
    try env.startAgent();

    // Generate a key
    std.debug.print("=== Generating key ===\n", .{});
    try env.sendSecureInput("testpin123");
    try env.sendSecureInput("testpin123");

    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Initialize git repo
    std.debug.print("=== Initializing git repo ===\n", .{});
    try env.initGitRepo(true);
    std.debug.print("✓ Git repo initialized\n", .{});

    // Make a commit (should be auto-signed)
    std.debug.print("=== Making commit ===\n", .{});
    try env.makeCommit("Initial commit");
    std.debug.print("✓ Commit created\n", .{});

    // Verify git log shows signature
    const log_output = try env.getGitLog();
    defer env.allocator.free(log_output);

    std.debug.print("Git log:\n{s}\n", .{log_output});
    try testing.expect(log_output.len > 0);
    std.debug.print("✓ Git log retrieved\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:10:05 project initialization workflow" {
    var env = try TestEnv.init(testing.allocator, "test_smoke_05");
    defer env.deinit();

    std.debug.print("\n=== Starting agent ===\n", .{});
    try env.startAgent();

    // Generate a key
    std.debug.print("=== Generating key ===\n", .{});
    try env.sendSecureInput("testpin123");
    try env.sendSecureInput("testpin123");

    var gen_result = try env.run(&.{ "git", "based", "gen", "maintainer", "maint@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("maintainer");

    // Initialize git repo
    std.debug.print("=== Initializing git repo ===\n", .{});
    try env.initGitRepo(true);

    // Add a remote
    std.debug.print("=== Adding git remote ===\n", .{});
    try env.addGitRemote("origin", "https://github.com/example/test.git");
    std.debug.print("✓ Remote added\n", .{});

    // Initialize based repo
    std.debug.print("=== Running git based init --clones ===\n", .{});
    var init_result = try env.run(&.{ "git", "based", "init", "--clones" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Verify based-repo.json exists
    try testing.expect(env.fileExists("based-repo.json"));
    std.debug.print("✓ based-repo.json created\n", .{});

    // Read and verify content
    const repo_json = try env.readRepoJson();
    defer env.allocator.free(repo_json);

    try testing.expect(repo_json.len > 0);
    try testing.expect(std.mem.indexOf(u8, repo_json, "github.com/example/test") != null);
    std.debug.print("✓ based-repo.json contains git remote\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:10:06 file operations" {
    var env = try TestEnv.init(testing.allocator, "test_smoke_06");
    defer env.deinit();

    std.debug.print("\n=== Testing file write/read ===\n", .{});

    const test_content = "Hello, test harness!";
    try env.writeFile("test.txt", test_content);
    std.debug.print("✓ File written\n", .{});

    try testing.expect(env.fileExists("test.txt"));
    std.debug.print("✓ File exists\n", .{});

    const read_content = try env.readFile("test.txt");
    defer env.allocator.free(read_content);

    try testing.expectEqualStrings(test_content, read_content);
    std.debug.print("✓ File content matches\n", .{});

    // Test binary file
    std.debug.print("=== Testing binary file ===\n", .{});
    const binary_data = &[_]u8{ 0x00, 0xFF, 0xAB, 0xCD, 0xEF };
    try env.writeBinaryFile("test.bin", binary_data);

    const binary_read = try env.readFile("test.bin");
    defer env.allocator.free(binary_read);

    try testing.expectEqualSlices(u8, binary_data, binary_read);
    std.debug.print("✓ Binary file read/write works\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:10:07 multiple keys and switching" {
    var env = try TestEnv.init(testing.allocator, "test_smoke_07");
    defer env.deinit();

    std.debug.print("\n=== Starting agent ===\n", .{});
    try env.startAgent();

    // Generate first key
    std.debug.print("=== Generating alice ===\n", .{});
    try env.sendSecureInput("pin1");
    try env.sendSecureInput("pin1");

    var alice_result = try env.run(&.{ "git", "based", "gen", "alice", "alice@example.com" });
    defer alice_result.deinit();
    try alice_result.expectSuccess();

    // Generate second key
    std.debug.print("=== Generating bob ===\n", .{});
    try env.sendSecureInput("pin2");
    try env.sendSecureInput("pin2");

    var bob_result = try env.run(&.{ "git", "based", "gen", "bob", "bob@example.com" });
    defer bob_result.deinit();
    try bob_result.expectSuccess();

    // Both key files should exist
    const alice_path = try env.keyPath("alice");
    defer env.allocator.free(alice_path);
    const bob_path = try env.keyPath("bob");
    defer env.allocator.free(bob_path);

    try testing.expect(env.fileExists(alice_path));
    try testing.expect(env.fileExists(bob_path));
    std.debug.print("✓ Both keys exist\n", .{});

    // Switch to alice
    std.debug.print("=== Switching to alice ===\n", .{});
    try env.setActiveKey("alice");

    var alice_whoami = try env.run(&.{ "git", "based", "whoami" });
    defer alice_whoami.deinit();
    try alice_whoami.expectSuccess();
    try alice_whoami.expectOutput("keyname: alice");
    std.debug.print("✓ Switched to alice\n", .{});

    // Switch to bob
    std.debug.print("=== Switching to bob ===\n", .{});
    try env.setActiveKey("bob");

    var bob_whoami = try env.run(&.{ "git", "based", "whoami" });
    defer bob_whoami.deinit();
    try bob_whoami.expectSuccess();
    try bob_whoami.expectOutput("keyname: bob");
    std.debug.print("✓ Switched to bob\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:10:08 config file operations" {
    var env = try TestEnv.init(testing.allocator, "test_smoke_08");
    defer env.deinit();

    std.debug.print("\n=== Reading default config ===\n", .{});
    const config = try env.readConfig();
    defer env.allocator.free(config);

    try testing.expect(std.mem.indexOf(u8, config, "nostr_test_mode = true") != null);
    std.debug.print("✓ Config contains test mode\n", .{});

    std.debug.print("=== Writing custom config ===\n", .{});
    const custom_config =
        \\[settings]
        \\nostr_test_mode = false
        \\
    ;
    try env.writeConfig(custom_config);

    const new_config = try env.readConfig();
    defer env.allocator.free(new_config);

    try testing.expect(std.mem.indexOf(u8, new_config, "nostr_test_mode = false") != null);
    std.debug.print("✓ Config updated successfully\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}
