const std = @import("std");
const testing = std.testing;
const harness = @import("harness.zig");
const TestEnv = harness.TestEnv;

// ============================================================================
// Error Handling Tests - Verify graceful failures and helpful messages
// ============================================================================

test "cli:80:01 commands without agent show helpful error" {
    var env = try TestEnv.init(testing.allocator, "test_error_01");
    defer env.deinit();

    std.debug.print("\n=== Testing commands without agent ===\n", .{});

    // Don't start agent - try commands that require it
    var whoami_result = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_result.deinit();

    try whoami_result.expectFailure();
    std.debug.print("✓ Command fails without agent\n", .{});

    var npub_result = try env.run(&.{ "git", "based", "npub" });
    defer npub_result.deinit();

    try npub_result.expectFailure();
    std.debug.print("✓ Multiple commands fail gracefully\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:02 commands outside repo show helpful error" {
    var env = try TestEnv.init(testing.allocator, "test_error_02");
    defer env.deinit();

    std.debug.print("\n=== Testing repo-dependent commands outside repo ===\n", .{});
    try env.startAgent();

    // Generate key first (doesn't require repo)
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Try init without git repo
    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();

    try init_result.expectFailure();
    std.debug.print("✓ Init fails outside git repo\n", .{});

    // Try publish without repo card
    var publish_result = try env.run(&.{ "git", "based", "publish" });
    defer publish_result.deinit();

    try publish_result.expectFailure();
    std.debug.print("✓ Publish fails without repo card\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:03 commands without active key show helpful error" {
    var env = try TestEnv.init(testing.allocator, "test_error_03");
    defer env.deinit();

    std.debug.print("\n=== Testing commands without active key ===\n", .{});
    try env.startAgent();

    // Don't set BASED_ACTIVE - commands should fail
    var whoami_result = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_result.deinit();

    try whoami_result.expectFailure();
    std.debug.print("✓ Whoami fails without active key\n", .{});

    var npub_result = try env.run(&.{ "git", "based", "npub" });
    defer npub_result.deinit();

    try npub_result.expectFailure();
    std.debug.print("✓ Npub fails without active key\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:04 invalid file paths handled gracefully" {
    var env = try TestEnv.init(testing.allocator, "test_error_04");
    defer env.deinit();

    std.debug.print("\n=== Testing invalid file paths ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Try to sign nonexistent file
    try env.sendSecureInput("testpin");
    var sign_result = try env.run(&.{ "git", "based", "minisign-sign", "nonexistent.bin" });
    defer sign_result.deinit();

    try sign_result.expectFailure();
    std.debug.print("✓ Sign fails on nonexistent file\n", .{});

    // Try to rebroadcast nonexistent event
    var broadcast_result = try env.run(&.{ "git", "based", "broadcast", "missing.json" });
    defer broadcast_result.deinit();

    try broadcast_result.expectFailure();
    std.debug.print("✓ Broadcast fails on nonexistent file\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:05 malformed based-repo.json shows error" {
    var env = try TestEnv.init(testing.allocator, "test_error_05");
    defer env.deinit();

    std.debug.print("\n=== Testing malformed repo card ===\n", .{});
    try env.startAgent();

    // Initialize git repo
    try env.initGitRepo(true);

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Create malformed JSON
    const bad_json = "{ this is not valid json }";
    try env.writeFile("based-repo.json", bad_json);
    std.debug.print("✓ Created malformed repo card\n", .{});

    // Try to publish - should fail
    var publish_result = try env.run(&.{ "git", "based", "publish" });
    defer publish_result.deinit();

    try publish_result.expectFailure();
    std.debug.print("✓ Publish fails with malformed JSON\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:06 switch to nonexistent key fails" {
    var env = try TestEnv.init(testing.allocator, "test_error_06");
    defer env.deinit();

    std.debug.print("\n=== Testing switch to nonexistent key ===\n", .{});
    try env.startAgent();

    // Try to switch to a key that doesn't exist
    var switch_result = try env.run(&.{ "git", "based", "switch", "doesnotexist" });
    defer switch_result.deinit();

    try switch_result.expectFailure();
    std.debug.print("✓ Switch fails for nonexistent key\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:07 delete nonexistent key fails" {
    var env = try TestEnv.init(testing.allocator, "test_error_07");
    defer env.deinit();

    std.debug.print("\n=== Testing delete nonexistent key ===\n", .{});
    try env.startAgent();

    // Try to delete a key that doesn't exist
    try env.sendSecureInput("anypin");
    var del_result = try env.run(&.{ "git", "based", "del", "doesnotexist" });
    defer del_result.deinit();

    try del_result.expectFailure();
    std.debug.print("✓ Delete fails for nonexistent key\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:08 commands with missing arguments show usage" {
    var env = try TestEnv.init(testing.allocator, "test_error_08");
    defer env.deinit();

    std.debug.print("\n=== Testing missing arguments ===\n", .{});
    try env.startAgent();

    // Gen without enough arguments
    var gen_result = try env.run(&.{ "git", "based", "gen" });
    defer gen_result.deinit();

    try gen_result.expectFailure();
    try gen_result.expectOutput("Usage:");
    std.debug.print("✓ Gen shows usage without arguments\n", .{});

    // Announce without message
    var announce_result = try env.run(&.{ "git", "based", "announce" });
    defer announce_result.deinit();

    try announce_result.expectFailure();
    try announce_result.expectOutput("Usage:");
    std.debug.print("✓ Announce shows usage without arguments\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:09 invalid npub format rejected" {
    var env = try TestEnv.init(testing.allocator, "test_error_09");
    defer env.deinit();

    std.debug.print("\n=== Testing invalid npub format ===\n", .{});
    try env.startAgent();

    // Initialize git repo
    try env.initGitRepo(true);

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(
        &.{ "git", "based", "init", "--name", "Test", "--description", "Test" },
    );
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Try to mention with invalid npub
    var announce_result = try env.run(&.{
        "git", "based",            "announce", "Test message",
        "-m",  "not-a-valid-npub",
    });
    defer announce_result.deinit();

    try announce_result.expectFailure();
    std.debug.print("✓ Invalid npub rejected\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:10 verify without signature file fails" {
    var env = try TestEnv.init(testing.allocator, "test_error_10");
    defer env.deinit();

    std.debug.print("\n=== Testing verify without signature ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Get pubkey
    var pubkey_result = try env.run(&.{ "git", "based", "minisign-pubkey" });
    defer pubkey_result.deinit();
    try pubkey_result.expectSuccess();

    const pubkey = std.mem.trim(u8, pubkey_result.stdout, &std.ascii.whitespace);
    const pubkey_content = try std.fmt.allocPrint(env.allocator, "untrusted comment: key\n{s}\n", .{pubkey});
    defer env.allocator.free(pubkey_content);
    try env.writeFile("test.pub", pubkey_content);

    // Create file but don't sign it
    try env.writeFile("unsigned.bin", "test data");

    // Try to verify without signature
    var verify_result = try env.run(&.{ "git", "based", "minisign-verify", "unsigned.bin", "test.pub" });
    defer verify_result.deinit();

    try verify_result.expectFailure();
    try verify_result.expectOutput("Signature file not found");
    std.debug.print("✓ Verify fails without signature file\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:11 help flag works" {
    var env = try TestEnv.init(testing.allocator, "test_error_11");
    defer env.deinit();

    std.debug.print("\n=== Testing help flag ===\n", .{});

    // Help doesn't require agent
    var help_result = try env.run(&.{ "git", "based", "-h" });
    defer help_result.deinit();

    try help_result.expectSuccess();
    try help_result.expectOutput("Usage:");
    try help_result.expectOutput("Commands:");
    std.debug.print("✓ Help displays correctly\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:80:12 version command works" {
    var env = try TestEnv.init(testing.allocator, "test_error_12");
    defer env.deinit();

    std.debug.print("\n=== Testing version flag ===\n", .{});

    // Version doesn't require agent
    var version_result = try env.run(&.{ "git", "based", "version" });
    defer version_result.deinit();

    try version_result.expectSuccess();
    try version_result.expectOutput("git-based v");
    std.debug.print("✓ Version displays correctly\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}
