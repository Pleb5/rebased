// tests/agent/90_end_to_end_test.zig - E2E Test Suite for Agent

const std = @import("std");
const testing = std.testing;
const based = @import("based");
const dispatch = based.agent.dispatch;
const client = based.agent.client;
const Config = based.Config;

// Reuse TestPty from the main test file
const TestPty = @import("../testpty.zig").TestPty;

test "ag:90:01 wrong PIN returns error" {
    const allocator = testing.allocator;

    var test_dir = try std.fs.cwd().makeOpenPath("test_e2e_wrong_pin", .{});
    defer test_dir.close();
    defer std.fs.cwd().deleteTree("test_e2e_wrong_pin") catch {};

    const test_dir_path = try std.fs.cwd().realpathAlloc(allocator, "test_e2e_wrong_pin");
    defer allocator.free(test_dir_path);

    var pty = try TestPty.create(allocator);
    defer pty.destroy();

    var config = try Config.load(allocator, test_dir_path);
    defer config.deinit();

    var server_agent = try dispatch.Agent.init(allocator, &config);
    defer server_agent.deinit();
    try server_agent.initKeyCache();

    const pty_path_copy = try allocator.dupe(u8, pty.slave_path);
    defer allocator.free(pty_path_copy);
    try server_agent.cache.?.secure_input.setTty(pty_path_copy);

    var test_client = try client.Client.init(allocator, &config);
    defer test_client.deinit();
    test_client.agent.direct_agent = &server_agent;

    const correct_pin = "correct123";
    const wrong_pin = "wrong456";

    // Generate key with correct PIN
    std.debug.print("→ Generating key with correct PIN...\n", .{});
    try pty.writeInput(correct_pin);
    try pty.writeInput(correct_pin);
    try test_client.generateKey("test");
    std.debug.print("✔ Key generated\n", .{});

    // Unload that key
    try test_client.unloadKey("test");

    // Verify it's actually unloaded
    if (server_agent.cache.?.contains("test")) {
        std.debug.print("⚠ WARNING: Key still in cache after unload!\n", .{});
    }

    // Try to access with wrong PIN (cache will auto-load with wrong PIN)
    std.debug.print("→ Attempting to load with wrong PIN...\n", .{});
    try pty.writeInput(wrong_pin);

    // This should fail with DecryptionFailed
    const result = test_client.npub("test");
    try testing.expectError(error.DecryptionFailed, result);
    std.debug.print("✔ Wrong PIN correctly rejected\n", .{});

    // Now try with correct PIN - should work
    std.debug.print("→ Loading with correct PIN...\n", .{});
    try pty.writeInput(correct_pin);
    const npub = try test_client.npub("test");
    try testing.expect(std.mem.startsWith(u8, npub, "npub1"));
    std.debug.print("✔ Correct PIN accepted: {s}\n", .{npub});

    // Key is now cached - no PIN needed for subsequent operations
    const email = try test_client.email("test");
    try testing.expectEqual(@as(usize, 0), email.len); // No email set yet
    std.debug.print("✔ Cached key accessed without PIN\n", .{});
}

test "ag:90:02 invalid nsec on import" {
    const allocator = testing.allocator;

    var test_dir = try std.fs.cwd().makeOpenPath("test_e2e_invalid_nsec", .{});
    defer test_dir.close();
    defer std.fs.cwd().deleteTree("test_e2e_invalid_nsec") catch {};

    const test_dir_path = try std.fs.cwd().realpathAlloc(allocator, "test_e2e_invalid_nsec");
    defer allocator.free(test_dir_path);

    var pty = try TestPty.create(allocator);
    defer pty.destroy();

    var config = try Config.load(allocator, test_dir_path);
    defer config.deinit();

    var server_agent = try dispatch.Agent.init(allocator, &config);
    defer server_agent.deinit();
    try server_agent.initKeyCache();

    const pty_path_copy = try allocator.dupe(u8, pty.slave_path);
    defer allocator.free(pty_path_copy);
    try server_agent.cache.?.secure_input.setTty(pty_path_copy);

    var test_client = try client.Client.init(allocator, &config);
    defer test_client.deinit();
    test_client.agent.direct_agent = &server_agent;

    const pin = "test1234";

    // Try to import with invalid nsec
    std.debug.print("→ Attempting to import with invalid nsec...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput("not_a_valid_nsec"); // Garbage

    const result = test_client.addKey("invalid");
    try testing.expectError(error.InvalidKeyFormat, result);
    std.debug.print("✔ Invalid nsec correctly rejected\n", .{});

    // Try with malformed nsec (wrong prefix)
    std.debug.print("→ Attempting with wrong prefix...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput("npub1somevalidlookingbutnotnsec"); // Wrong prefix

    const result2 = test_client.addKey("invalid2");
    try testing.expectError(error.InvalidKeyFormat, result2);
    std.debug.print("✔ Wrong prefix correctly rejected\n", .{});

    // Now import valid nsec from generated key
    std.debug.print("→ Generating valid key to get real nsec...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("valid_source");

    // Get the nsec
    try pty.writeInput(pin);
    try test_client.nsec("valid_source");
    const pty_output = try pty.readOutput(allocator);
    defer allocator.free(pty_output);

    var nsec: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, pty_output, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, &std.ascii.whitespace);
        if (std.mem.startsWith(u8, trimmed, "nsec1")) {
            nsec = trimmed;
            break;
        }
    }
    const nsec_value = nsec orelse return error.NsecNotFound;

    // Import with valid nsec - should work
    std.debug.print("→ Importing with valid nsec...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput(nsec_value);
    try pty.writeInput(pin);
    try test_client.addKey("valid_import");
    std.debug.print("✔ Valid nsec accepted\n", .{});

    // Verify they're the same key
    const npub1 = try allocator.dupe(u8, try test_client.npub("valid_source"));
    defer allocator.free(npub1);
    try pty.writeInput(pin);
    const npub2 = try allocator.dupe(u8, try test_client.npub("valid_import"));
    defer allocator.free(npub2);

    try testing.expectEqualStrings(npub1, npub2);
    std.debug.print("✔ Imported key matches source: {s}\n", .{npub1});
}

test "ag:90:03 complete roundtrip with crypto verification" {
    const allocator = testing.allocator;

    var test_dir = try std.fs.cwd().makeOpenPath("test_e2e_roundtrip", .{});
    defer test_dir.close();
    defer std.fs.cwd().deleteTree("test_e2e_roundtrip") catch {};

    const test_dir_path = try std.fs.cwd().realpathAlloc(allocator, "test_e2e_roundtrip");
    defer allocator.free(test_dir_path);

    var pty = try TestPty.create(allocator);
    defer pty.destroy();

    var config = try Config.load(allocator, test_dir_path);
    defer config.deinit();

    var server_agent = try dispatch.Agent.init(allocator, &config);
    defer server_agent.deinit();
    try server_agent.initKeyCache();

    const pty_path_copy = try allocator.dupe(u8, pty.slave_path);
    defer allocator.free(pty_path_copy);
    try server_agent.cache.?.secure_input.setTty(pty_path_copy);

    var test_client = try client.Client.init(allocator, &config);
    defer test_client.deinit();
    test_client.agent.direct_agent = &server_agent;

    const pin = "test1234";

    // Generate original key
    std.debug.print("→ Generating original key...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("original");

    // Load and get npub
    const original_npub = try allocator.dupe(u8, try test_client.npub("original"));
    defer allocator.free(original_npub);
    std.debug.print("✔ Original npub: {s}\n", .{original_npub});

    // Export nsec
    try pty.writeInput(pin);
    try test_client.nsec("original");
    const pty_output = try pty.readOutput(allocator);
    defer allocator.free(pty_output);

    var nsec: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, pty_output, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, &std.ascii.whitespace);
        if (std.mem.startsWith(u8, trimmed, "nsec1")) {
            nsec = trimmed;
            break;
        }
    }
    const nsec_value = nsec orelse return error.NsecNotFound;
    std.debug.print("✔ Exported nsec\n", .{});

    // Import as copy
    std.debug.print("→ Importing as copy...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput(nsec_value);
    try pty.writeInput(pin);
    try test_client.addKey("copy");

    // Compare npubs
    try pty.writeInput(pin);
    const copy_npub = try allocator.dupe(u8, try test_client.npub("copy"));
    defer allocator.free(copy_npub);
    try testing.expectEqualStrings(original_npub, copy_npub);
    std.debug.print("✔ Npubs match\n", .{});

    // Sign with both keys
    var message_hash: [32]u8 = undefined;
    std.crypto.random.bytes(&message_hash);

    const sig_original = try allocator.dupe(u8, try test_client.nostrSign("original", &message_hash));
    defer allocator.free(sig_original);

    const sig_copy = try allocator.dupe(u8, try test_client.nostrSign("copy", &message_hash));
    defer allocator.free(sig_copy);

    std.debug.print("✔ Both keys can sign\n", .{});

    // Extract pubkey from npub for verification
    var pubkey_buf: [32]u8 = undefined;
    var output_data: [64]u8 = undefined;
    const npub_decoded = try based.bech32.Bech32.decode(original_npub, output_data[0..]);
    @memcpy(&pubkey_buf, npub_decoded.data[0..32]);

    // Verify both signatures
    const verify_original = try test_client.bip340Verify(&pubkey_buf, &message_hash, @ptrCast(sig_original[0..64]));
    const verify_copy = try test_client.bip340Verify(&pubkey_buf, &message_hash, @ptrCast(sig_copy[0..64]));

    try testing.expect(verify_original);
    try testing.expect(verify_copy);
    std.debug.print("✔ Both signatures verify - roundtrip complete!\n", .{});

    // Test that wrong signature fails
    var wrong_sig: [64]u8 = undefined;
    std.crypto.random.bytes(&wrong_sig);
    const verify_wrong = try test_client.bip340Verify(&pubkey_buf, &message_hash, &wrong_sig);
    try testing.expect(!verify_wrong);
    std.debug.print("✔ Invalid signature correctly rejected\n", .{});
}

test "ag:90:04 cache persistence across operations" {
    const allocator = testing.allocator;

    var test_dir = try std.fs.cwd().makeOpenPath("test_e2e_cache", .{});
    defer test_dir.close();
    defer std.fs.cwd().deleteTree("test_e2e_cache") catch {};

    const test_dir_path = try std.fs.cwd().realpathAlloc(allocator, "test_e2e_cache");
    defer allocator.free(test_dir_path);

    var pty = try TestPty.create(allocator);
    defer pty.destroy();

    var config = try Config.load(allocator, test_dir_path);
    defer config.deinit();

    var server_agent = try dispatch.Agent.init(allocator, &config);
    defer server_agent.deinit();
    try server_agent.initKeyCache();

    const pty_path_copy = try allocator.dupe(u8, pty.slave_path);
    defer allocator.free(pty_path_copy);
    try server_agent.cache.?.secure_input.setTty(pty_path_copy);

    var test_client = try client.Client.init(allocator, &config);
    defer test_client.deinit();
    test_client.agent.direct_agent = &server_agent;

    const pin = "test1234";

    // Generate key
    std.debug.print("→ Generating key...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("cached");

    // First access needs PIN (auto-loads into cache)
    std.debug.print("→ First access (loads into cache)...\n", .{});
    try pty.writeInput(pin);

    const npub1 = try allocator.dupe(u8, try test_client.npub("cached"));
    defer allocator.free(npub1);
    std.debug.print("✔ Loaded: {s}\n", .{npub1});

    // Subsequent accesses don't need PIN (cached)
    std.debug.print("→ Subsequent accesses (from cache)...\n", .{});
    const npub2 = try allocator.dupe(u8, try test_client.npub("cached"));
    defer allocator.free(npub2);
    const email = try test_client.email("cached"); // No PIN needed
    const ssh_key = try test_client.sshPubkey("cached"); // No PIN needed

    try testing.expectEqualStrings(npub1, npub2);
    try testing.expectEqual(@as(usize, 0), email.len);
    try testing.expect(ssh_key.len > 0);
    std.debug.print("✔ All cached accesses succeeded without PIN\n", .{});

    // Unload removes from cache
    std.debug.print("→ Unloading key...\n", .{});
    try test_client.unloadKey("cached");

    // Next access needs PIN again
    std.debug.print("→ Access after unload (needs PIN)...\n", .{});
    try pty.writeInput(pin);
    const npub3 = try test_client.npub("cached");
    try testing.expectEqualStrings(npub1, npub3);
    std.debug.print("✔ Reloaded successfully\n", .{});
}

test "ag:90:05 list keys shows all stored keys" {
    const allocator = testing.allocator;

    var test_dir = try std.fs.cwd().makeOpenPath("test_e2e_list_keys", .{});
    defer test_dir.close();
    defer std.fs.cwd().deleteTree("test_e2e_list_keys") catch {};

    const test_dir_path = try std.fs.cwd().realpathAlloc(allocator, "test_e2e_list_keys");
    defer allocator.free(test_dir_path);

    var pty = try TestPty.create(allocator);
    defer pty.destroy();

    var config = try Config.load(allocator, test_dir_path);
    defer config.deinit();

    var server_agent = try dispatch.Agent.init(allocator, &config);
    defer server_agent.deinit();
    try server_agent.initKeyCache();

    const pty_path_copy = try allocator.dupe(u8, pty.slave_path);
    defer allocator.free(pty_path_copy);
    try server_agent.cache.?.secure_input.setTty(pty_path_copy);

    var test_client = try client.Client.init(allocator, &config);
    defer test_client.deinit();
    test_client.agent.direct_agent = &server_agent;

    const pin = "test1234";

    // List should be empty initially
    std.debug.print("→ Listing keys (should be empty)...\n", .{});
    const keys_empty = try test_client.listKeys();
    const count_empty = std.mem.readInt(u32, keys_empty.count[0..4], .big);
    try testing.expectEqual(@as(u32, 0), count_empty);
    std.debug.print("✓ Empty list confirmed\n", .{});

    // Generate some keys
    std.debug.print("→ Generating keys...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("key1");

    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("key2");

    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("key3");
    std.debug.print("✓ Generated 3 keys\n", .{});

    // List should show all 3
    std.debug.print("→ Listing keys...\n", .{});
    const keys = try test_client.listKeys();
    const count = std.mem.readInt(u32, keys.count[0..4], .big);

    std.debug.print("Found {d} keys:\n", .{count});
    try testing.expectEqual(@as(u32, 3), count);

    // Iterate and verify all names are present
    var iter = keys.keyIterator();
    var found_key1 = false;
    var found_key2 = false;
    var found_key3 = false;

    while (iter.next()) |key_name| {
        std.debug.print("  - {s}\n", .{key_name});
        if (std.mem.eql(u8, key_name, "key1")) found_key1 = true;
        if (std.mem.eql(u8, key_name, "key2")) found_key2 = true;
        if (std.mem.eql(u8, key_name, "key3")) found_key3 = true;
    }

    try testing.expect(found_key1);
    try testing.expect(found_key2);
    try testing.expect(found_key3);
    std.debug.print("✓ All keys found in list\n", .{});
}

test "ag:90:06 list keys shows loaded status correctly" {
    const allocator = testing.allocator;

    var test_dir = try std.fs.cwd().makeOpenPath("test_e2e_list_loaded", .{});
    defer test_dir.close();
    defer std.fs.cwd().deleteTree("test_e2e_list_loaded") catch {};

    const test_dir_path = try std.fs.cwd().realpathAlloc(allocator, "test_e2e_list_loaded");
    defer allocator.free(test_dir_path);

    var pty = try TestPty.create(allocator);
    defer pty.destroy();

    var config = try Config.load(allocator, test_dir_path);
    defer config.deinit();

    var server_agent = try dispatch.Agent.init(allocator, &config);
    defer server_agent.deinit();
    try server_agent.initKeyCache();

    const pty_path_copy = try allocator.dupe(u8, pty.slave_path);
    defer allocator.free(pty_path_copy);
    try server_agent.cache.?.secure_input.setTty(pty_path_copy);

    var test_client = try client.Client.init(allocator, &config);
    defer test_client.deinit();
    test_client.agent.direct_agent = &server_agent;

    const pin = "test1234";

    // Generate two keys
    std.debug.print("→ Generating keys...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("loaded_key");

    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("unloaded_key");

    // Explicitly unload both first to ensure clean state
    std.debug.print("→ Unloading both keys...\n", .{});
    try test_client.unloadKey("loaded_key");
    try test_client.unloadKey("unloaded_key");

    // Load only one key into cache
    std.debug.print("→ Loading one key into cache...\n", .{});
    try pty.writeInput(pin);
    _ = try test_client.npub("loaded_key"); // This loads it into cache

    // Verify cache state before listing
    const loaded_key_in_cache = server_agent.cache.?.contains("loaded_key");
    const unloaded_key_in_cache = server_agent.cache.?.contains("unloaded_key");
    std.debug.print("Cache check: loaded_key={any}, unloaded_key={any}\n", .{ loaded_key_in_cache, unloaded_key_in_cache });
    try testing.expect(loaded_key_in_cache);
    try testing.expect(!unloaded_key_in_cache);

    // List keys and check loaded status
    std.debug.print("→ Listing keys to check loaded status...\n", .{});
    const keys = try test_client.listKeys();

    // Parse the response to check loaded flags
    const bytes = keys.asBytes();
    var pos: usize = 9;
    const count = std.mem.readInt(u32, keys.count[0..4], .big);

    var i: u32 = 0;
    while (i < count) : (i += 1) {
        const name_len = std.mem.readInt(u32, bytes[pos..][0..4], .big);
        pos += 4;

        const name = bytes[pos .. pos + name_len];
        pos += name_len;

        const loaded = bytes[pos] == 1;
        pos += 1;

        std.debug.print("  {s}: loaded={any}\n", .{ name, loaded });

        if (std.mem.eql(u8, name, "loaded_key")) {
            try testing.expect(loaded);
            std.debug.print("✓ loaded_key correctly shows as loaded\n", .{});
        }
        if (std.mem.eql(u8, name, "unloaded_key")) {
            try testing.expect(!loaded);
            std.debug.print("✓ unloaded_key correctly shows as not loaded\n", .{});
        }
    }
}

test "ag:90:07 list keys after delete shows remaining" {
    const allocator = testing.allocator;

    var test_dir = try std.fs.cwd().makeOpenPath("test_e2e_list_delete", .{});
    defer test_dir.close();
    defer std.fs.cwd().deleteTree("test_e2e_list_delete") catch {};

    const test_dir_path = try std.fs.cwd().realpathAlloc(allocator, "test_e2e_list_delete");
    defer allocator.free(test_dir_path);

    var pty = try TestPty.create(allocator);
    defer pty.destroy();

    var config = try Config.load(allocator, test_dir_path);
    defer config.deinit();

    var server_agent = try dispatch.Agent.init(allocator, &config);
    defer server_agent.deinit();
    try server_agent.initKeyCache();

    const pty_path_copy = try allocator.dupe(u8, pty.slave_path);
    defer allocator.free(pty_path_copy);
    try server_agent.cache.?.secure_input.setTty(pty_path_copy);

    var test_client = try client.Client.init(allocator, &config);
    defer test_client.deinit();
    test_client.agent.direct_agent = &server_agent;

    const pin = "test1234";

    // Generate keys
    std.debug.print("→ Generating 3 keys...\n", .{});
    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("keep1");
    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("delete_me");
    try pty.writeInput(pin);
    try pty.writeInput(pin);
    try test_client.generateKey("keep2");

    // Verify all 3 exist
    const keys_before = try test_client.listKeys();
    const count_before = std.mem.readInt(u32, keys_before.count[0..4], .big);
    try testing.expectEqual(@as(u32, 3), count_before);
    std.debug.print("✓ 3 keys created\n", .{});

    // Delete one
    std.debug.print("→ Deleting one key...\n", .{});
    try pty.writeInput(pin);
    try test_client.deleteKey("delete_me");

    // List should show only 2
    const keys_after = try test_client.listKeys();
    const count_after = std.mem.readInt(u32, keys_after.count[0..4], .big);
    try testing.expectEqual(@as(u32, 2), count_after);

    // Verify the right ones remain
    var iter = keys_after.keyIterator();
    var found_keep1 = false;
    var found_keep2 = false;
    var found_deleted = false;

    while (iter.next()) |key_name| {
        std.debug.print("  Remaining: {s}\n", .{key_name});
        if (std.mem.eql(u8, key_name, "keep1")) found_keep1 = true;
        if (std.mem.eql(u8, key_name, "keep2")) found_keep2 = true;
        if (std.mem.eql(u8, key_name, "delete_me")) found_deleted = true;
    }

    try testing.expect(found_keep1);
    try testing.expect(found_keep2);
    try testing.expect(!found_deleted);
    std.debug.print("✓ Correct keys remain after delete\n", .{});
}
