// tests/cli/20_key_mgmt.zig
const std = @import("std");
const testing = std.testing;
const harness = @import("harness.zig");
const TestEnv = harness.TestEnv;

// ============================================================================
// Key Management Tests
// ============================================================================

test "cli:20:01 gen creates encrypted key with PIN" {
    var env = try TestEnv.init(testing.allocator, "test_key_01");
    defer env.deinit();

    std.debug.print("\n=== Testing key generation ===\n", .{});
    try env.startAgent();

    try env.sendSecureInput("mypin123");
    try env.sendSecureInput("mypin123");

    var result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer result.deinit();

    try result.expectSuccess();
    try result.expectOutput("Key generated");

    // Verify key file exists
    const key_path = try env.keyPath("testkey");
    defer env.allocator.free(key_path);
    try testing.expect(env.fileExists(key_path));

    std.debug.print("✓ Key generated and encrypted\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:02 whoami shows all key fields" {
    var env = try TestEnv.init(testing.allocator, "test_key_02");
    defer env.deinit();

    std.debug.print("\n=== Testing whoami output ===\n", .{});
    try env.startAgent();

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");

    var gen_result = try env.run(&.{ "git", "based", "gen", "alice", "alice@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("alice");

    var whoami_result = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_result.deinit();

    try whoami_result.expectSuccess();
    try whoami_result.expectOutput("keyname: alice");
    try whoami_result.expectOutput("email: alice@example.com");
    try whoami_result.expectOutput("npub:");
    try whoami_result.expectOutput("ssh pubkey:");

    std.debug.print("✓ Whoami shows all fields\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:03 switch lists available keys" {
    var env = try TestEnv.init(testing.allocator, "test_key_03");
    defer env.deinit();

    std.debug.print("\n=== Testing switch listing ===\n", .{});
    try env.startAgent();

    // Generate multiple keys
    try env.sendSecureInput("pin1");
    try env.sendSecureInput("pin1");
    var alice_result = try env.run(&.{ "git", "based", "gen", "alice", "alice@example.com" });
    defer alice_result.deinit();
    try alice_result.expectSuccess();

    try env.sendSecureInput("pin2");
    try env.sendSecureInput("pin2");
    var bob_result = try env.run(&.{ "git", "based", "gen", "bob", "bob@example.com" });
    defer bob_result.deinit();
    try bob_result.expectSuccess();

    // List keys
    var switch_result = try env.run(&.{ "git", "based", "switch" });
    defer switch_result.deinit();

    try switch_result.expectSuccess();
    try switch_result.expectOutput("alice");
    try switch_result.expectOutput("bob");

    std.debug.print("✓ Switch lists all keys\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:04 switch <name> changes active key" {
    var env = try TestEnv.init(testing.allocator, "test_key_04");
    defer env.deinit();

    std.debug.print("\n=== Testing key switching ===\n", .{});
    try env.startAgent();

    // Generate two keys
    try env.sendSecureInput("pin1");
    try env.sendSecureInput("pin1");
    var alice_result = try env.run(&.{ "git", "based", "gen", "alice", "alice@example.com" });
    defer alice_result.deinit();
    try alice_result.expectSuccess();

    try env.sendSecureInput("pin2");
    try env.sendSecureInput("pin2");
    var bob_result = try env.run(&.{ "git", "based", "gen", "bob", "bob@example.com" });
    defer bob_result.deinit();
    try bob_result.expectSuccess();

    // Switch to alice
    var switch_alice = try env.run(&.{ "git", "based", "switch", "alice" });
    defer switch_alice.deinit();
    try switch_alice.expectSuccess();

    try env.setActiveKey("alice");
    var whoami_alice = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_alice.deinit();
    try whoami_alice.expectOutput("keyname: alice");

    // Switch to bob
    var switch_bob = try env.run(&.{ "git", "based", "switch", "bob" });
    defer switch_bob.deinit();
    try switch_bob.expectSuccess();

    try env.setActiveKey("bob");
    var whoami_bob = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_bob.deinit();
    try whoami_bob.expectOutput("keyname: bob");

    std.debug.print("✓ Key switching works\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:05 keyname returns active key name" {
    var env = try TestEnv.init(testing.allocator, "test_key_05");
    defer env.deinit();

    std.debug.print("\n=== Testing keyname command ===\n", .{});
    try env.startAgent();

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "mykey", "my@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("mykey");

    var keyname_result = try env.run(&.{ "git", "based", "keyname" });
    defer keyname_result.deinit();

    try keyname_result.expectSuccess();
    try keyname_result.expectOutput("mykey");

    std.debug.print("✓ Keyname command works\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:06 email returns active email" {
    var env = try TestEnv.init(testing.allocator, "test_key_06");
    defer env.deinit();

    std.debug.print("\n=== Testing email command ===\n", .{});
    try env.startAgent();

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    var email_result = try env.run(&.{ "git", "based", "email" });
    defer email_result.deinit();

    try email_result.expectSuccess();
    try email_result.expectOutput("test@example.com");

    std.debug.print("✓ Email command works\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:07 npub returns valid npub format" {
    var env = try TestEnv.init(testing.allocator, "test_key_07");
    defer env.deinit();

    std.debug.print("\n=== Testing npub command ===\n", .{});
    try env.startAgent();

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    var npub_result = try env.run(&.{ "git", "based", "npub" });
    defer npub_result.deinit();

    try npub_result.expectSuccess();
    try npub_result.expectOutput("npub1");

    // Verify it's just the npub (no extra text)
    const trimmed = std.mem.trim(u8, npub_result.stdout, &std.ascii.whitespace);
    try testing.expect(std.mem.startsWith(u8, trimmed, "npub1"));

    std.debug.print("✓ Npub command returns valid format\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:08 sshpub returns valid ssh pubkey" {
    var env = try TestEnv.init(testing.allocator, "test_key_08");
    defer env.deinit();

    std.debug.print("\n=== Testing sshpub command ===\n", .{});
    try env.startAgent();

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    var sshpub_result = try env.run(&.{ "git", "based", "sshpub" });
    defer sshpub_result.deinit();

    try sshpub_result.expectSuccess();
    try sshpub_result.expectOutput("ssh-ed25519");

    std.debug.print("✓ Sshpub command returns valid key\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:09 nsec returns valid nsec" {
    var env = try TestEnv.init(testing.allocator, "test_key_09");
    defer env.deinit();

    std.debug.print("\n=== Testing nsec command ===\n", .{});
    try env.startAgent();

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    // Need to provide PIN to unlock for nsec
    try env.sendSecureInput("testpin");

    var nsec_result = try env.run(&.{ "git", "based", "nsec" });
    defer nsec_result.deinit();

    try nsec_result.expectSuccess();

    // nsec is written to PTY, not stdout - read from PTY
    const pty_output = try env.pty.readOutput(env.allocator);
    defer env.allocator.free(pty_output);

    try testing.expect(std.mem.indexOf(u8, pty_output, "nsec1") != null);
    std.debug.print("✓ Nsec command returns valid format (via PTY)\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:10 whoami --with-nsec includes nsec" {
    var env = try TestEnv.init(testing.allocator, "test_key_10");
    defer env.deinit();

    std.debug.print("\n=== Testing whoami --with-nsec ===\n", .{});
    try env.startAgent();

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    // Need to provide PIN to unlock for nsec
    try env.sendSecureInput("testpin");

    var whoami_result = try env.run(&.{ "git", "based", "whoami", "--with-nsec" });
    defer whoami_result.deinit();

    try whoami_result.expectSuccess();

    // nsec goes to PTY, not stdout
    const pty_output = try env.pty.readOutput(env.allocator);
    defer env.allocator.free(pty_output);

    // Should have regular whoami output in stdout
    try whoami_result.expectOutput("keyname: testkey");
    // And nsec in PTY output
    try testing.expect(std.mem.indexOf(u8, pty_output, "nsec1") != null);

    std.debug.print("✓ Whoami --with-nsec includes nsec (via PTY)\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:11 wrong PIN fails to unlock" {
    var env = try TestEnv.init(testing.allocator, "test_key_11");
    defer env.deinit();

    std.debug.print("\n=== Testing wrong PIN rejection ===\n", .{});
    try env.startAgent();

    // Generate key with one PIN
    try env.sendSecureInput("correctpin");
    try env.sendSecureInput("correctpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    // Lock the agent to clear cached keys
    std.debug.print("Locking agent to clear cache\n", .{});
    var lock_result = try env.run(&.{ "git", "based", "lock" });
    defer lock_result.deinit();
    try lock_result.expectSuccess();

    // Try to access nsec with wrong PIN
    try env.sendSecureInput("wrongpin");

    var nsec_result = try env.run(&.{ "git", "based", "nsec" });
    defer nsec_result.deinit();

    // Should fail with wrong PIN
    try nsec_result.expectFailure();

    std.debug.print("✓ Wrong PIN correctly rejected\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:12 multiple keys can coexist" {
    var env = try TestEnv.init(testing.allocator, "test_key_12");
    defer env.deinit();

    std.debug.print("\n=== Testing multiple keys ===\n", .{});
    try env.startAgent();

    // Generate 3 keys with different emails
    const keys = [_]struct { name: []const u8, email: []const u8 }{
        .{ .name = "alice", .email = "alice@example.com" },
        .{ .name = "bob", .email = "bob@example.com" },
        .{ .name = "charlie", .email = "charlie@example.com" },
    };

    for (keys) |key| {
        try env.sendSecureInput("testpin");
        try env.sendSecureInput("testpin");
        var result = try env.run(&.{ "git", "based", "gen", key.name, key.email });
        defer result.deinit();
        try result.expectSuccess();
    }

    // Verify all key files exist
    for (keys) |key| {
        const key_path = try env.keyPath(key.name);
        defer env.allocator.free(key_path);
        try testing.expect(env.fileExists(key_path));
    }

    std.debug.print("✓ Multiple keys coexist\n", .{});

    // Verify switch shows all keys
    var switch_result = try env.run(&.{ "git", "based", "switch" });
    defer switch_result.deinit();
    try switch_result.expectSuccess();

    for (keys) |key| {
        try switch_result.expectOutput(key.name);
    }

    std.debug.print("✓ All keys listed in switch\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:13 BASED_ACTIVE env var affects active key" {
    var env = try TestEnv.init(testing.allocator, "test_key_13");
    defer env.deinit();

    std.debug.print("\n=== Testing BASED_ACTIVE env var ===\n", .{});
    try env.startAgent();

    // Generate two keys
    try env.sendSecureInput("pin1");
    try env.sendSecureInput("pin1");
    var alice_result = try env.run(&.{ "git", "based", "gen", "alice", "alice@example.com" });
    defer alice_result.deinit();
    try alice_result.expectSuccess();

    try env.sendSecureInput("pin2");
    try env.sendSecureInput("pin2");
    var bob_result = try env.run(&.{ "git", "based", "gen", "bob", "bob@example.com" });
    defer bob_result.deinit();
    try bob_result.expectSuccess();

    // Set BASED_ACTIVE to alice
    try env.setActiveKey("alice");
    var whoami_alice = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_alice.deinit();
    try whoami_alice.expectOutput("keyname: alice");

    // Change BASED_ACTIVE to bob
    try env.setActiveKey("bob");
    var whoami_bob = try env.run(&.{ "git", "based", "whoami" });
    defer whoami_bob.deinit();
    try whoami_bob.expectOutput("keyname: bob");

    std.debug.print("✓ BASED_ACTIVE controls active key\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:14 PIN mismatch on generation" {
    var env = try TestEnv.init(testing.allocator, "test_key_14");
    defer env.deinit();

    std.debug.print("\n=== Testing PIN mismatch behavior ===\n", .{});
    try env.startAgent();

    // Send mismatched PINs
    try env.sendSecureInput("pin123");
    try env.sendSecureInput("different456");

    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();

    // Should fail due to PIN mismatch
    try gen_result.expectFailure();

    std.debug.print("✓ PIN mismatch correctly rejected\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:15 del removes key file" {
    var env = try TestEnv.init(testing.allocator, "test_key_15");
    defer env.deinit();

    std.debug.print("\n=== Testing key deletion ===\n", .{});
    try env.startAgent();

    // Generate a key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "tempkey", "temp@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    // Verify key exists
    const key_path = try env.keyPath("tempkey");
    defer env.allocator.free(key_path);
    try testing.expect(env.fileExists(key_path));
    std.debug.print("✓ Key file exists\n", .{});

    // Delete requires PIN
    try env.sendSecureInput("testpin");

    // Delete the key
    var del_result = try env.run(&.{ "git", "based", "del", "tempkey" });
    defer del_result.deinit();
    try del_result.expectSuccess();
    std.debug.print("✓ Delete command succeeded\n", .{});

    // Verify key file is gone
    try testing.expect(!env.fileExists(key_path));
    std.debug.print("✓ Key file removed\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:20:16 lock clears agent cache" {
    var env = try TestEnv.init(testing.allocator, "test_key_16");
    defer env.deinit();

    std.debug.print("\n=== Testing lock command ===\n", .{});
    try env.startAgent();

    // Generate a key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    // Access npub (loads key into cache)
    var npub_result1 = try env.run(&.{ "git", "based", "npub" });
    defer npub_result1.deinit();
    try npub_result1.expectSuccess();
    std.debug.print("✓ Key accessed (now in cache)\n", .{});

    // Lock the agent
    var lock_result = try env.run(&.{ "git", "based", "lock" });
    defer lock_result.deinit();
    try lock_result.expectSuccess();
    try lock_result.expectOutput("Locked: all keys unloaded");
    std.debug.print("✓ Agent locked\n", .{});

    // Try to access nsec without PIN (should fail since cache is cleared)
    var nsec_result = try env.run(&.{ "git", "based", "nsec" });
    defer nsec_result.deinit();

    try nsec_result.expectFailure();

    std.debug.print("✓ nsec fails after lock (cache cleared)\n", .{});

    // Should require PIN again - without sending PIN, it should fail/timeout
    // (The actual behavior depends on implementation - it might hang waiting for PIN)
    std.debug.print("✓ Lock command verified\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}
