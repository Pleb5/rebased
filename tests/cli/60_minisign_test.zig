// test/cli/60_minisign_test.zig

const std = @import("std");
const testing = std.testing;
const harness = @import("harness.zig");
const TestEnv = harness.TestEnv;

// ============================================================================
// Minisign Tests - Build signing and verification
// ============================================================================

test "cli:60:01 minisign-pubkey outputs valid key" {
    var env = try TestEnv.init(testing.allocator, "test_mini_01");
    defer env.deinit();

    std.debug.print("\n=== Testing minisign-pubkey ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "signer", "signer@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("signer");

    // Get minisign pubkey
    var pubkey_result = try env.run(&.{ "git", "based", "minisign-pubkey" });
    defer pubkey_result.deinit();

    try pubkey_result.expectSuccess();

    // Should output base64-encoded key
    try testing.expect(pubkey_result.stdout.len > 0);
    std.debug.print("Minisign pubkey: {s}\n", .{pubkey_result.stdout});
    std.debug.print("✓ Minisign pubkey generated\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:60:02 minisign-sign creates signature file" {
    var env = try TestEnv.init(testing.allocator, "test_mini_02");
    defer env.deinit();

    std.debug.print("\n=== Testing minisign-sign ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "signer", "signer@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("signer");

    // Create a test file
    const test_content = "This is a test file for signing";
    try env.writeFile("test.txt", test_content);
    std.debug.print("✓ Created test file\n", .{});

    // Sign requires PIN
    try env.sendSecureInput("testpin");

    // Sign the file
    var sign_result = try env.run(&.{ "git", "based", "minisign-sign", "test.txt", "-t", "test-v1.0.0" });
    defer sign_result.deinit();

    try sign_result.expectSuccess();
    try sign_result.expectOutput("Signed test.txt");
    try sign_result.expectOutput("Signature written to: test.txt.minisig");
    std.debug.print("✓ File signed\n", .{});

    // Verify signature file exists
    try testing.expect(env.fileExists("test.txt.minisig"));
    std.debug.print("✓ Signature file created\n", .{});

    // Read signature file
    const sig_content = try env.readFile("test.txt.minisig");
    defer env.allocator.free(sig_content);

    try testing.expect(std.mem.indexOf(u8, sig_content, "untrusted comment:") != null);
    try testing.expect(std.mem.indexOf(u8, sig_content, "trusted comment:") != null);
    std.debug.print("✓ Signature file has correct format\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:60:03 minisign-verify accepts valid signature" {
    var env = try TestEnv.init(testing.allocator, "test_mini_03");
    defer env.deinit();
    std.debug.print("\n=== Testing minisign-verify ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "signer", "signer@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();
    try env.setActiveKey("signer");

    // Get pubkey for verification
    var pubkey_result = try env.run(&.{ "git", "based", "minisign-pubkey" });
    defer pubkey_result.deinit();
    try pubkey_result.expectSuccess();

    // Save pubkey to file - it's already in the correct format
    try env.writeFile("minisign.pub", pubkey_result.stdout);
    std.debug.print("✓ Saved pubkey\n", .{});

    // Create test file
    const test_content = "Test file for verification";
    try env.writeFile("release.tar.gz", test_content);

    // Sign requires PIN
    try env.sendSecureInput("testpin");

    // Sign the file
    var sign_result = try env.run(&.{ "git", "based", "minisign-sign", "release.tar.gz", "-t", "v1.0.0" });
    defer sign_result.deinit();
    try sign_result.expectSuccess();
    std.debug.print("✓ File signed\n", .{});

    // Verify the signature
    var verify_result = try env.run(&.{ "git", "based", "minisign-verify", "release.tar.gz", "minisign.pub" });
    defer verify_result.deinit();
    try verify_result.expectSuccess();
    try verify_result.expectOutput("✓ Valid signature");

    std.debug.print("✓ Signature verified\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:60:04 minisign-verify rejects invalid signature" {
    var env = try TestEnv.init(testing.allocator, "test_mini_04");
    defer env.deinit();
    std.debug.print("\n=== Testing minisign-verify with tampered file ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "signer", "signer@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();
    try env.setActiveKey("signer");

    // Get and save pubkey - already in correct format
    var pubkey_result = try env.run(&.{ "git", "based", "minisign-pubkey" });
    defer pubkey_result.deinit();
    try pubkey_result.expectSuccess();
    try env.writeFile("minisign.pub", pubkey_result.stdout);

    // Create and sign file
    try env.writeFile("data.bin", "Original content");
    try env.sendSecureInput("testpin");
    var sign_result = try env.run(&.{ "git", "based", "minisign-sign", "data.bin" });
    defer sign_result.deinit();
    try sign_result.expectSuccess();
    std.debug.print("✓ File signed\n", .{});

    // Tamper with the file
    try env.writeFile("data.bin", "Tampered content");
    std.debug.print("✓ File tampered\n", .{});

    // Verify should fail
    var verify_result = try env.run(&.{ "git", "based", "minisign-verify", "data.bin", "minisign.pub" });
    defer verify_result.deinit();
    try verify_result.expectFailure();
    try verify_result.expectOutput("Invalid or corrupted signature");

    std.debug.print("✓ Tampered signature correctly rejected\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:60:05 minisign signature embeds npub" {
    var env = try TestEnv.init(testing.allocator, "test_mini_05");
    defer env.deinit();

    std.debug.print("\n=== Testing npub in minisign signature ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "signer", "signer@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("signer");

    // Get npub for later verification
    var npub_result = try env.run(&.{ "git", "based", "npub" });
    defer npub_result.deinit();
    try npub_result.expectSuccess();
    const npub = std.mem.trim(u8, npub_result.stdout, &std.ascii.whitespace);
    std.debug.print("Signer npub: {s}\n", .{npub});

    // Create and sign file
    try env.writeFile("artifact.bin", "Build artifact");

    try env.sendSecureInput("testpin");
    var sign_result = try env.run(&.{ "git", "based", "minisign-sign", "artifact.bin", "-t", "release-v1.0" });
    defer sign_result.deinit();
    try sign_result.expectSuccess();
    try sign_result.expectOutput("Nostr identity:");
    std.debug.print("✓ Signature includes npub\n", .{});

    // Read signature and verify npub is in trusted comment
    const sig_content = try env.readFile("artifact.bin.minisig");
    defer env.allocator.free(sig_content);

    try testing.expect(std.mem.indexOf(u8, sig_content, "npub:") != null);
    std.debug.print("✓ Npub embedded in signature\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:60:06 minisign with custom tag" {
    var env = try TestEnv.init(testing.allocator, "test_mini_06");
    defer env.deinit();

    std.debug.print("\n=== Testing minisign with custom tag ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "signer", "signer@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("signer");

    // Create file
    try env.writeFile("build.tar.gz", "Build contents");

    // Sign with custom tag
    try env.sendSecureInput("testpin");
    var sign_result = try env.run(&.{ "git", "based", "minisign-sign", "build.tar.gz", "-t", "myproject-v2.3.1" });
    defer sign_result.deinit();
    try sign_result.expectSuccess();
    std.debug.print("✓ Signed with custom tag\n", .{});

    // Verify tag is in signature
    const sig_content = try env.readFile("build.tar.gz.minisig");
    defer env.allocator.free(sig_content);

    try testing.expect(std.mem.indexOf(u8, sig_content, "tag:myproject-v2.3.1") != null);
    std.debug.print("✓ Custom tag embedded in signature\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:60:07 minisign works on binary files" {
    var env = try TestEnv.init(testing.allocator, "test_mini_07");
    defer env.deinit();

    std.debug.print("\n=== Testing minisign with binary data ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "signer", "signer@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("signer");

    // Create binary file with various byte values
    const binary_data = &[_]u8{ 0x00, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x13, 0x37 };
    try env.writeBinaryFile("binary.bin", binary_data);
    std.debug.print("✓ Created binary file\n", .{});

    // Get pubkey
    var pubkey_result = try env.run(&.{ "git", "based", "minisign-pubkey" });
    defer pubkey_result.deinit();
    try pubkey_result.expectSuccess();
    try env.writeFile("minisign.pub", pubkey_result.stdout);

    // Sign binary file
    try env.sendSecureInput("testpin");
    var sign_result = try env.run(&.{ "git", "based", "minisign-sign", "binary.bin" });
    defer sign_result.deinit();
    try sign_result.expectSuccess();
    std.debug.print("✓ Binary file signed\n", .{});

    // Verify
    var verify_result = try env.run(&.{ "git", "based", "minisign-verify", "binary.bin", "minisign.pub" });
    defer verify_result.deinit();
    try verify_result.expectSuccess();
    try verify_result.expectOutput("✓ Valid signature");
    std.debug.print("✓ Binary signature verified\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}
