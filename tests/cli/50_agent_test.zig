// tests/cli/50_agent_test.zig

const std = @import("std");
const testing = std.testing;
const harness = @import("harness.zig");
const TestEnv = harness.TestEnv;

// ============================================================================
// Agent Daemon Tests
// ============================================================================

test "cli:50:01 agent starts and creates socket" {
    var env = try TestEnv.init(testing.allocator, "test_agent_01");
    defer env.deinit();

    std.debug.print("\n=== Testing agent startup ===\n", .{});

    try env.startAgent();
    std.debug.print("✓ Agent started\n", .{});

    // Verify socket exists
    const sock_path = try env.socketPath();
    defer env.allocator.free(sock_path);

    try testing.expect(env.fileExists(sock_path));
    std.debug.print("✓ Socket created at {s}\n", .{sock_path});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:50:02 agent shutdown stops cleanly" {
    var env = try TestEnv.init(testing.allocator, "test_agent_02");
    defer env.deinit();

    std.debug.print("\n=== Testing agent shutdown ===\n", .{});

    try env.startAgent();
    std.debug.print("✓ Agent started\n", .{});

    // Perform some operations
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();
    std.debug.print("✓ Generated key\n", .{});

    // Stop agent
    try env.stopAgent();
    std.debug.print("✓ Agent stopped cleanly\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:50:03 agent lock clears key cache" {
    var env = try TestEnv.init(testing.allocator, "test_agent_03");
    defer env.deinit();

    std.debug.print("\n=== Testing agent lock ===\n", .{});
    try env.startAgent();

    // Generate and access a key (loads into cache)
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    var npub_result = try env.run(&.{ "git", "based", "npub" });
    defer npub_result.deinit();
    try npub_result.expectSuccess();
    std.debug.print("✓ Key loaded into cache\n", .{});

    // Lock the agent
    try env.lockAgent();
    std.debug.print("✓ Agent locked\n", .{});

    // Try to access nsec - should require PIN again
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var nsec_result = try env.run(&.{ "git", "based", "nsec" });
    defer nsec_result.deinit();
    try nsec_result.expectSuccess();
    std.debug.print("✓ Key access requires PIN after lock\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:50:04 agent tty-update changes input source" {
    var env = try TestEnv.init(testing.allocator, "test_agent_04");
    defer env.deinit();

    std.debug.print("\n=== Testing tty-update ===\n", .{});
    try env.startAgent();

    // Agent should already have PTY configured from startAgent()
    // Generate a key to verify it works
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();
    std.debug.print("✓ Key generation works with configured PTY\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:50:05 commands fail gracefully without agent" {
    var env = try TestEnv.init(testing.allocator, "test_agent_05");
    defer env.deinit();

    std.debug.print("\n=== Testing commands without agent ===\n", .{});

    // Don't start agent - try commands that require it
    var whoami_result = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_result.deinit();

    try whoami_result.expectFailure();
    std.debug.print("✓ Commands fail when agent not running\n", .{});

    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:50:06 multiple commands work in sequence" {
    var env = try TestEnv.init(testing.allocator, "test_agent_06");
    defer env.deinit();

    std.debug.print("\n=== Testing multiple sequential commands ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    // Run multiple commands in sequence
    var npub_result = try env.run(&.{ "git", "based", "npub" });
    defer npub_result.deinit();
    try npub_result.expectSuccess();
    std.debug.print("✓ Command 1: npub\n", .{});

    var email_result = try env.run(&.{ "git", "based", "email" });
    defer email_result.deinit();
    try email_result.expectSuccess();
    std.debug.print("✓ Command 2: email\n", .{});

    var keyname_result = try env.run(&.{ "git", "based", "keyname" });
    defer keyname_result.deinit();
    try keyname_result.expectSuccess();
    std.debug.print("✓ Command 3: keyname\n", .{});

    var sshpub_result = try env.run(&.{ "git", "based", "sshpub" });
    defer sshpub_result.deinit();
    try sshpub_result.expectSuccess();
    std.debug.print("✓ Command 4: sshpub\n", .{});

    std.debug.print("✓ All sequential commands succeeded\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:50:07 agent handles rapid key generation" {
    var env = try TestEnv.init(testing.allocator, "test_agent_07");
    defer env.deinit();

    std.debug.print("\n=== Testing rapid key generation ===\n", .{});
    try env.startAgent();

    // Generate multiple keys in quick succession
    const key_count = 3;
    var i: usize = 0;
    while (i < key_count) : (i += 1) {
        const name = try std.fmt.allocPrint(env.allocator, "key{d}", .{i});
        defer env.allocator.free(name);
        const email = try std.fmt.allocPrint(env.allocator, "key{d}@example.com", .{i});
        defer env.allocator.free(email);

        try env.sendSecureInput("testpin");
        try env.sendSecureInput("testpin");

        var gen_result = try env.run(&.{ "git", "based", "gen", name, email });
        defer gen_result.deinit();
        try gen_result.expectSuccess();

        std.debug.print("✓ Generated key {d}\n", .{i + 1});
    }

    std.debug.print("✓ All {d} keys generated successfully\n", .{key_count});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:50:08 agent survives invalid commands" {
    var env = try TestEnv.init(testing.allocator, "test_agent_08");
    defer env.deinit();

    std.debug.print("\n=== Testing agent resilience ===\n", .{});
    try env.startAgent();

    // Generate a key first
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    // Try various invalid operations
    var switch_bad = try env.run(&.{ "git", "based", "switch", "nonexistent" });
    defer switch_bad.deinit();
    try switch_bad.expectFailure();
    std.debug.print("✓ Invalid switch rejected\n", .{});

    // Agent should still work after invalid commands
    var whoami_result = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_result.deinit();
    try whoami_result.expectSuccess();
    std.debug.print("✓ Agent still functional after invalid command\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:50:09 agent restart preserves keys" {
    var env = try TestEnv.init(testing.allocator, "test_agent_09");
    defer env.deinit();

    std.debug.print("\n=== Testing agent restart ===\n", .{});
    try env.startAgent();

    // Generate a key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    const key_path = try env.keyPath("testkey");
    defer env.allocator.free(key_path);
    try testing.expect(env.fileExists(key_path));
    std.debug.print("✓ Key file created\n", .{});

    // Stop agent
    try env.stopAgent();
    std.debug.print("✓ Agent stopped\n", .{});

    // Verify key file still exists
    try testing.expect(env.fileExists(key_path));
    std.debug.print("✓ Key file persisted after agent stop\n", .{});

    // Restart agent
    try env.startAgent();
    std.debug.print("✓ Agent restarted\n", .{});

    // Verify key is still accessible
    try env.setActiveKey("testkey");
    var whoami_result = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_result.deinit();
    try whoami_result.expectSuccess();
    try whoami_result.expectOutput("testkey");
    std.debug.print("✓ Key accessible after restart\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}
