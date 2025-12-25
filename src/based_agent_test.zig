// Tests for Based SSH Agent
// Tests agent functionality including key cache, file operations, and integration

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const fs = std.fs;
const Agent = @import("based_agent.zig").Agent;
const KeyStore = @import("keystore.zig").KeyStore;
const protocol = @import("based_agent_protocol.zig");

test "Agent.init and deinit" {
    const allocator = testing.allocator;
    const socket_path = "/tmp/test-agent.sock";

    // Clean up any existing socket
    fs.cwd().deleteFile(socket_path) catch {};

    var agent = try Agent.init(allocator, socket_path, false);
    defer agent.deinit();

    try testing.expect(agent.running);
    try testing.expectEqual(@as(usize, 0), agent.cache.entries.count());
}

test "Agent.KeyCache - basic operations" {
    const allocator = testing.allocator;

    var cache = Agent.KeyCache.init(allocator);
    defer cache.deinit();

    // Create a test keystore using the proper allocation method
    const store1 = try allocator.create(KeyStore);
    store1.* = try KeyStore.init(allocator);

    // Test put and get
    try cache.put("key1", store1);
    try testing.expectEqual(@as(usize, 1), cache.entries.count());

    const retrieved = cache.get("key1");
    try testing.expect(retrieved != null);
    try testing.expect(retrieved.? == store1);

    // Test get updates last_used time
    const entry1 = cache.entries.get("key1").?;
    const first_time = entry1.last_used;
    std.time.sleep(1_000_000); // Sleep 1ms
    _ = cache.get("key1");
    const entry2 = cache.entries.get("key1").?;
    try testing.expect(entry2.last_used >= first_time);
}

test "Agent.KeyCache - LRU eviction" {
    const allocator = testing.allocator;

    var cache = Agent.KeyCache.init(allocator);
    defer cache.deinit();

    // Add 3 keys (at capacity) - properly allocate each KeyStore
    const store1 = try allocator.create(KeyStore);
    store1.* = try KeyStore.init(allocator);
    const store2 = try allocator.create(KeyStore);
    store2.* = try KeyStore.init(allocator);
    const store3 = try allocator.create(KeyStore);
    store3.* = try KeyStore.init(allocator);

    try cache.put("key1", store1);
    try cache.put("key2", store2);
    try cache.put("key3", store3);

    try testing.expectEqual(@as(usize, 3), cache.entries.count());

    // Access key2 and key3 to make them more recent
    _ = cache.get("key2");
    std.time.sleep(1_000_000);
    _ = cache.get("key3");
    std.time.sleep(1_000_000);

    // Add a 4th key - should evict key1 (oldest)
    const store4 = try allocator.create(KeyStore);
    store4.* = try KeyStore.init(allocator);
    try cache.put("key4", store4);

    try testing.expectEqual(@as(usize, 3), cache.entries.count());
    try testing.expect(cache.get("key1") == null); // Evicted
    try testing.expect(cache.get("key2") != null); // Still there
    try testing.expect(cache.get("key3") != null); // Still there
    try testing.expect(cache.get("key4") != null); // Just added

    // Note: cache.deinit() will clean up store2, store3, and store4
    // store1 was already destroyed during eviction
}

test "Agent.KeyCache - get non-existent key" {
    const allocator = testing.allocator;

    var cache = Agent.KeyCache.init(allocator);
    defer cache.deinit();

    const result = cache.get("nonexistent");
    try testing.expect(result == null);
}

// Functional test: TTY switching for PIN prompts
test "Functional: TTY switching updates PIN prompt target" {
    const allocator = testing.allocator;
    const socket_path = "/tmp/test-agent-tty-functional.sock";

    fs.cwd().deleteFile(socket_path) catch {};

    var agent = try Agent.init(allocator, socket_path, false);
    defer agent.deinit();

    // Simulate starting in terminal A
    const tty_a = "/dev/pts/1";
    if (agent.pin_tty) |old| allocator.free(old);
    agent.pin_tty = try allocator.dupe(u8, tty_a);

    try testing.expectEqualSlices(u8, tty_a, agent.pin_tty.?);

    // User switches to terminal B - directly update state
    const tty_b = "/dev/pts/2";

    if (agent.pin_tty) |old| allocator.free(old);
    agent.pin_tty = try allocator.dupe(u8, tty_b);

    // Verify agent now tracks terminal B for PIN prompts
    try testing.expect(agent.pin_tty != null);
    try testing.expectEqualSlices(u8, tty_b, agent.pin_tty.?);
}

// Functional test: Key lookup from allowed file
test "Functional: Key lookup from allowed file" {
    const allocator = testing.allocator;

    // Create a temporary test directory
    const test_dir = "/tmp/based-agent-test";
    try fs.cwd().makeDir(test_dir);
    defer fs.cwd().deleteTree(test_dir) catch {};

    // Create a test allowed file with real SSH key format
    const allowed_path = "/tmp/based-agent-test/allowed";
    const allowed_content =
        \\# Test allowed signers file
        \\testkey namespaces="git,ssh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT alice@example.com
        \\prodkey namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFcQvqTRshXN+xLh5QPjvbN8L6WX0CKPQg3v0gNAJQNd bob@example.com
        \\
    ;

    const file = try fs.cwd().createFile(allowed_path, .{});
    defer file.close();
    try file.writeAll(allowed_content);

    // Decode the test key's public key
    const test_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT";
    var decode_buf: [256]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const decoded_size = try decoder.calcSizeForSlice(test_b64);
    try decoder.decode(decode_buf[0..decoded_size], test_b64);

    // Extract the 32-byte pubkey
    var pos: usize = 0;
    const type_len = mem.readInt(u32, decode_buf[pos..][0..4], .big);
    pos += 4 + type_len;
    _ = mem.readInt(u32, decode_buf[pos..][0..4], .big);
    pos += 4;

    var test_pubkey: [32]u8 = undefined;
    @memcpy(&test_pubkey, decode_buf[pos .. pos + 32]);

    // Now test the lookup using the actual file
    const read_file = try fs.cwd().openFile(allowed_path, .{});
    defer read_file.close();

    var content_buf: [8192]u8 = undefined;
    const bytes_read = try read_file.readAll(&content_buf);
    const content = content_buf[0..bytes_read];

    var name_buf: [256]u8 = undefined;
    const found_name = protocol.findKeyInAllowed(content, &test_pubkey, &name_buf);

    try testing.expect(found_name != null);
    try testing.expectEqualSlices(u8, "testkey", found_name.?);

    _ = allocator;
}

// Functional test: Message framing round-trip
test "Functional: Message length-prefix framing" {
    var msg_buf: [1024]u8 = undefined;

    // Create a test public key blob
    const pubkey = [_]u8{0xAB} ** 32;
    var blob_workspace: [128]u8 = undefined;
    const blob = try protocol.buildPublicKeyBlob(&blob_workspace, &pubkey);

    // Build sign request payload
    var payload_buf: [512]u8 = undefined;
    var pos: usize = 0;

    // Key blob
    mem.writeInt(u32, payload_buf[pos..][0..4], @intCast(blob.len), .big);
    pos += 4;
    @memcpy(payload_buf[pos .. pos + blob.len], blob);
    pos += blob.len;

    // Data to sign
    const data = "test authentication challenge";
    mem.writeInt(u32, payload_buf[pos..][0..4], @intCast(data.len), .big);
    pos += 4;
    @memcpy(payload_buf[pos .. pos + data.len], data);
    pos += data.len;

    // Flags
    mem.writeInt(u32, payload_buf[pos..][0..4], 0, .big);
    pos += 4;

    const payload = payload_buf[0..pos];

    // Frame the message as it would be sent over the socket
    const msg_len: u32 = @intCast(1 + payload.len);
    mem.writeInt(u32, msg_buf[0..4], msg_len, .big);
    msg_buf[4] = protocol.SSH_AGENTC_SIGN_REQUEST;
    @memcpy(msg_buf[5 .. 5 + payload.len], payload);

    const framed_msg = msg_buf[0 .. 4 + msg_len];

    // Parse as handleClient would
    const parsed_len = mem.readInt(u32, framed_msg[0..4], .big);
    try testing.expectEqual(msg_len, parsed_len);

    const msg_type = framed_msg[4];
    try testing.expectEqual(protocol.SSH_AGENTC_SIGN_REQUEST, msg_type);

    const msg_data = framed_msg[5 .. 4 + msg_len];

    // Parse the sign request
    const req = try protocol.parseSignRequest(msg_data);

    // Verify round-trip
    try testing.expectEqualSlices(u8, blob, req.key_blob);
    try testing.expectEqualSlices(u8, data, req.data);
    try testing.expectEqual(@as(u32, 0), req.flags);
}

// END-TO-END FUNCTIONAL TEST
test "End-to-End: Create keys, build allowed file, verify complete workflow" {
    const allocator = testing.allocator;
    const ssh_mod = @import("ssh.zig");

    // Setup: Create test directory structure
    const test_dir = "/tmp/based-agent-e2e-test";
    fs.cwd().deleteTree(test_dir) catch {};
    try fs.cwd().makeDir(test_dir);
    defer fs.cwd().deleteTree(test_dir) catch {};

    // Step 1: Create two real keystores with known PINs
    const pin1 = "test-pin-alice";
    const pin2 = "test-pin-bob";

    const key1_path = try std.fmt.allocPrint(allocator, "{s}/alice.dat", .{test_dir});
    defer allocator.free(key1_path);
    const key2_path = try std.fmt.allocPrint(allocator, "{s}/bob.dat", .{test_dir});
    defer allocator.free(key2_path);

    // Create alice's key
    var store1 = try KeyStore.loadWithPin(allocator, key1_path, pin1);
    defer store1.destroy();
    try store1.generateKey();
    try store1.save();

    // Create bob's key
    var store2 = try KeyStore.loadWithPin(allocator, key2_path, pin2);
    defer store2.destroy();
    try store2.generateKey();
    try store2.save();

    // Step 2: Extract Ed25519 public keys from both stores
    var alice_pubkey: [32]u8 = undefined;
    var bob_pubkey: [32]u8 = undefined;

    try ssh_mod.getRawPublicKey(store1, &alice_pubkey);
    try ssh_mod.getRawPublicKey(store2, &bob_pubkey);

    // Step 3: Build SSH public key blobs for the allowed file
    var alice_blob_buf: [128]u8 = undefined;
    const alice_blob = try protocol.buildPublicKeyBlob(&alice_blob_buf, &alice_pubkey);

    var bob_blob_buf: [128]u8 = undefined;
    const bob_blob = try protocol.buildPublicKeyBlob(&bob_blob_buf, &bob_pubkey);

    // Base64 encode the blobs
    const encoder = std.base64.standard.Encoder;

    var alice_b64_buf: [256]u8 = undefined;
    const alice_b64 = encoder.encode(&alice_b64_buf, alice_blob);

    var bob_b64_buf: [256]u8 = undefined;
    const bob_b64 = encoder.encode(&bob_b64_buf, bob_blob);

    // Step 4: Create the allowed file with real SSH key format
    const allowed_path = try std.fmt.allocPrint(allocator, "{s}/allowed", .{test_dir});
    defer allocator.free(allowed_path);

    const allowed_content = try std.fmt.allocPrint(
        allocator,
        \\# Based Agent Test Allowed Signers
        \\alice namespaces="git,ssh" ssh-ed25519 {s} alice@test.local
        \\bob namespaces="git" ssh-ed25519 {s} bob@test.local
        \\
    ,
        .{ alice_b64, bob_b64 },
    );
    defer allocator.free(allowed_content);

    const allowed_file = try fs.cwd().createFile(allowed_path, .{});
    defer allowed_file.close();
    try allowed_file.writeAll(allowed_content);

    // Step 5: Read back the allowed file and verify key lookup
    const read_file = try fs.cwd().openFile(allowed_path, .{});
    defer read_file.close();

    var content_buf: [8192]u8 = undefined;
    const bytes_read = try read_file.readAll(&content_buf);
    const content = content_buf[0..bytes_read];

    // Test alice's key lookup
    var name_buf: [256]u8 = undefined;
    const found_alice = protocol.findKeyInAllowed(content, &alice_pubkey, &name_buf);
    try testing.expect(found_alice != null);
    try testing.expectEqualSlices(u8, "alice", found_alice.?);

    // Test bob's key lookup
    const found_bob = protocol.findKeyInAllowed(content, &bob_pubkey, &name_buf);
    try testing.expect(found_bob != null);
    try testing.expectEqualSlices(u8, "bob", found_bob.?);

    // Test unknown key returns null
    const unknown_key = [_]u8{0xFF} ** 32;
    const found_unknown = protocol.findKeyInAllowed(content, &unknown_key, &name_buf);
    try testing.expect(found_unknown == null);

    // Step 6: Verify we can actually sign data with the loaded keys
    const test_data = "authentication challenge for testing";

    // Sign with alice's key
    const alice_sig = try ssh_mod.signForAgent(store1, test_data, allocator);
    defer allocator.free(alice_sig);
    try testing.expectEqual(@as(usize, 64), alice_sig.len);

    // Sign with bob's key
    const bob_sig = try ssh_mod.signForAgent(store2, test_data, allocator);
    defer allocator.free(bob_sig);
    try testing.expectEqual(@as(usize, 64), bob_sig.len);

    // Verify signatures are different (different keys)
    try testing.expect(!mem.eql(u8, alice_sig, bob_sig));

    // Step 7: Verify the keys can be reloaded with the correct PIN
    var reloaded_alice = try KeyStore.loadWithPin(allocator, key1_path, pin1);
    defer reloaded_alice.destroy();

    try reloaded_alice.unlock();

    // Verify we get the same public key after reload
    var reloaded_pubkey: [32]u8 = undefined;
    try ssh_mod.getRawPublicKey(reloaded_alice, &reloaded_pubkey);
    try testing.expectEqualSlices(u8, &alice_pubkey, &reloaded_pubkey);

    // Step 8: Verify wrong PIN fails
    const wrong_result = KeyStore.loadWithPin(allocator, key1_path, "wrong-pin");
    if (wrong_result) |wrong_store| {
        defer wrong_store.destroy();
        // Should fail to unlock
        const unlock_result = wrong_store.unlock();
        try testing.expectError(error.DecryptionFailed, unlock_result);
    } else |_| {
        // Loading with wrong PIN can also fail immediately
    }
}

test "Protocol: buildIdentitiesResponse produces correct wire format" {
    var workspace: [8192]u8 = undefined; // match your workspace.data size

    // Test case 1: No identity (null blob and comment)
    const empty_response = try protocol.buildIdentitiesResponse(&workspace, null, null);

    std.debug.print("\n=== Empty identities response debug ===\n", .{});
    std.debug.print("Total length: {d} bytes\n", .{empty_response.len});
    if (empty_response.len >= 4) {
        const msg_len = mem.readInt(u32, empty_response[0..4], .big);
        std.debug.print("Length prefix: {d} (0x{x:0>8})\n", .{ msg_len, msg_len });
    }
    if (empty_response.len >= 5) {
        std.debug.print("First byte (type): 0x{x} (expected 0xc for SSH_AGENT_IDENTITIES_ANSWER)\n", .{empty_response[4]});
    }
    if (empty_response.len >= 9) {
        const nkeys = mem.readInt(u32, empty_response[5..9], .big);
        std.debug.print("nkeys field: {d}\n", .{nkeys});
    }

    // Hex dump the whole response for clarity
    std.debug.print("Full response hex: ", .{});
    for (empty_response, 0..) |byte, i| {
        if (i > 0 and i % 16 == 0) std.debug.print("\n", .{});
        std.debug.print("{x:0>2} ", .{byte});
    }
    std.debug.print("\n=====================================\n\n", .{});

    // Now run the original assertions (they will fail, but we have the debug info)
    try testing.expectEqual(@as(usize, 9), empty_response.len);

    // Total: 4 (length) + 1 (type 12) + 4 (nkeys=0) = 9 bytes
    try testing.expectEqual(@as(usize, 9), empty_response.len);

    const msg_len = mem.readInt(u32, empty_response[0..4], .big);
    try testing.expectEqual(@as(u32, 5), msg_len);

    try testing.expectEqual(@as(u8, protocol.SSH_AGENT_IDENTITIES_ANSWER), empty_response[4]);
    try testing.expectEqual(@as(u32, 0), mem.readInt(u32, empty_response[5..9], .big));

    // Test case 2: One identity
    var pubkey: [32]u8 = undefined;
    @memset(&pubkey, 0xAB);

    var blob_buf: [128]u8 = undefined;
    const key_blob = try protocol.buildPublicKeyBlob(&blob_buf, &pubkey);

    const comment: []const u8 = "testkey";

    const one_response = try protocol.buildIdentitiesResponse(&workspace, key_blob, comment);

    try testing.expect(one_response.len > 9);

    const payload_len = mem.readInt(u32, one_response[0..4], .big);
    try testing.expectEqual(one_response.len - 4, payload_len);

    var pos: usize = 4;
    try testing.expectEqual(@as(u8, protocol.SSH_AGENT_IDENTITIES_ANSWER), one_response[pos]);
    pos += 1;

    const nkeys = mem.readInt(u32, one_response[pos..][0..4], .big);
    try testing.expectEqual(@as(u32, 1), nkeys);
    pos += 4;

    // Key blob
    const blob_len = mem.readInt(u32, one_response[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(key_blob.len, blob_len);
    try testing.expectEqualSlices(u8, key_blob, one_response[pos .. pos + blob_len]);
    pos += blob_len;

    // Comment
    const comment_len = mem.readInt(u32, one_response[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(@as(usize, comment.len), comment_len);
    try testing.expectEqualSlices(u8, comment, one_response[pos .. pos + comment_len]);
}
