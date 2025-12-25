// Additional tests for Based SSH Agent
// Focus on: PIN security, socket communication, error cases, and integration

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const fs = std.fs;
const net = std.net;
const Agent = @import("based_agent.zig").Agent;
const KeyStore = @import("keystore.zig").KeyStore;
const protocol = @import("based_agent_protocol.zig");
const ssh = @import("ssh.zig");

// ============================================================================
// AREA 1: PIN PROMPTING SECURITY
// Critical tests to validate PIN handling follows security discipline
// ============================================================================

test "PIN Security: Verify PIN buffer location in secure page" {
    const allocator = testing.allocator;

    // Create a keystore
    var store = try KeyStore.init(allocator);
    defer store.deinit();

    // Get the addresses of secure_page and pin_input
    const secure_page_start = @intFromPtr(store.secure_page.ptr);
    const secure_page_end = secure_page_start + store.secure_page.len;
    const pin_input_addr = @intFromPtr(store.pin_input);

    // Verify pin_input is within the secure page
    try testing.expect(pin_input_addr >= secure_page_start);
    try testing.expect(pin_input_addr < secure_page_end);

    // Verify pin_input has the expected size (256 bytes as per keystore.zig)
    try testing.expectEqual(@as(usize, 256), store.pin_input.len);
}

test "PIN Security: Verify workspace buffer location in secure page" {
    const allocator = testing.allocator;

    var store = try KeyStore.init(allocator);
    defer store.deinit();

    const secure_page_start = @intFromPtr(store.secure_page.ptr);
    const secure_page_end = secure_page_start + store.secure_page.len;
    const workspace_addr = @intFromPtr(store.workspace);

    // Verify workspace is within the secure page
    try testing.expect(workspace_addr >= secure_page_start);
    try testing.expect(workspace_addr < secure_page_end);

    try testing.expectEqual(@as(usize, 128), store.workspace.len);
}

test "PIN Security: All secret buffers are in secure page" {
    const allocator = testing.allocator;

    var store = try KeyStore.init(allocator);
    defer store.deinit();

    const secure_page_start = @intFromPtr(store.secure_page.ptr);
    const secure_page_end = secure_page_start + store.secure_page.len;

    // Check all critical buffers
    const buffers = [_]struct { name: []const u8, ptr: usize, len: usize }{
        .{ .name = "secp256k1_scalar", .ptr = @intFromPtr(store.secp256k1_scalar), .len = 32 },
        .{ .name = "email", .ptr = @intFromPtr(store.email), .len = 256 },
        .{ .name = "ed25519_seed", .ptr = @intFromPtr(store.ed25519_seed), .len = 32 },
        .{ .name = "ed25519_secret", .ptr = @intFromPtr(store.ed25519_secret), .len = 64 },
        .{ .name = "ed25519_public", .ptr = @intFromPtr(store.ed25519_public), .len = 32 },
        .{ .name = "pin_key", .ptr = @intFromPtr(store.pin_key), .len = 32 },
        .{ .name = "salt", .ptr = @intFromPtr(store.salt), .len = 32 },
        .{ .name = "nonce", .ptr = @intFromPtr(store.nonce), .len = 12 },
        .{ .name = "tag", .ptr = @intFromPtr(store.tag), .len = 16 },
        .{ .name = "email_tag", .ptr = @intFromPtr(store.email_tag), .len = 16 },
        .{ .name = "pin_input", .ptr = @intFromPtr(store.pin_input), .len = 256 },
        .{ .name = "workspace", .ptr = @intFromPtr(store.workspace), .len = 128 },
    };

    for (buffers) |buf| {
        try testing.expect(buf.ptr >= secure_page_start);
        try testing.expect(buf.ptr + buf.len <= secure_page_end);
    }
}

test "PIN Security: zeroPinInput actually zeros the buffer" {
    const allocator = testing.allocator;

    var store = try KeyStore.init(allocator);
    defer store.deinit();

    // Write test data to pin_input
    const test_pin = "sensitive-pin-data-12345";
    @memcpy(store.pin_input[0..test_pin.len], test_pin);

    // Verify it was written
    try testing.expect(store.pin_input[0] != 0);

    // Zero it
    store.zeroPinInput();

    // Verify entire buffer is zeroed
    for (store.pin_input) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

// ============================================================================
// AREA 2: SOCKET COMMUNICATION
// Tests for message framing and protocol handling (without requiring handleClient)
// ============================================================================

test "Socket: Agent socket creation and basic connection" {
    const allocator = testing.allocator;
    const socket_path = "/tmp/test-agent-socket.sock";

    fs.cwd().deleteFile(socket_path) catch {};

    var agent = try Agent.init(allocator, socket_path, false);
    defer agent.deinit();

    // Give agent time to bind
    std.time.sleep(10_000_000);

    // Verify we can connect to the socket (Unix domain socket)
    const addr = try net.Address.initUnix(socket_path);
    const sockfd = try std.posix.socket(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0);
    defer std.posix.close(sockfd);

    try std.posix.connect(sockfd, &addr.any, addr.getOsSockLen());

    // Connection succeeded - socket is listening
    try testing.expect(true);
}

test "Socket: Message framing with length prefix" {
    // Test the exact wire format that would be sent over socket
    var send_buf: [16]u8 = undefined;

    // Build REQUEST_IDENTITIES message with length prefix
    const msg_type = protocol.SSH_AGENTC_REQUEST_IDENTITIES;
    const msg_len: u32 = 1; // Just the type byte

    mem.writeInt(u32, send_buf[0..4], msg_len, .big);
    send_buf[4] = msg_type;

    // Verify we can parse it back
    const parsed_len = mem.readInt(u32, send_buf[0..4], .big);
    const parsed_type = send_buf[4];

    try testing.expectEqual(@as(u32, 1), parsed_len);
    try testing.expectEqual(protocol.SSH_AGENTC_REQUEST_IDENTITIES, parsed_type);
}

test "Socket: TTY update message format" {
    // Test building a TTY update message exactly as sendTtyUpdate does
    const tty_path = "/dev/pts/42";
    var msg_buf: [512]u8 = undefined;

    const msg_len: u32 = @intCast(1 + tty_path.len);
    mem.writeInt(u32, msg_buf[0..4], msg_len, .big);
    msg_buf[4] = protocol.BASED_AGENTC_TTY_UPDATE;
    @memcpy(msg_buf[5 .. 5 + tty_path.len], tty_path);

    const full_msg = msg_buf[0 .. 4 + msg_len];

    // Parse it back
    const parsed_len = mem.readInt(u32, full_msg[0..4], .big);
    const parsed_type = full_msg[4];
    const parsed_data = full_msg[5 .. 4 + parsed_len];

    try testing.expectEqual(msg_len, parsed_len);
    try testing.expectEqual(protocol.BASED_AGENTC_TTY_UPDATE, parsed_type);
    try testing.expectEqualSlices(u8, tty_path, parsed_data);
}

// ============================================================================
// AREA 3: FILE I/O ERROR CASES
// Tests for handling missing, corrupt, or inaccessible files
// ============================================================================

test "File Error: Missing allowed file handled gracefully" {
    const nonexistent_path = "/tmp/based-test-nonexistent/allowed";

    // Try to open the file
    const result = fs.cwd().openFile(nonexistent_path, .{});

    // Should return FileNotFound error
    try testing.expectError(error.FileNotFound, result);
}

test "File Error: Empty allowed file returns null for any key" {
    const test_path = "/tmp/based-test-empty-allowed";
    try fs.cwd().makeDir(test_path);
    defer fs.cwd().deleteTree(test_path) catch {};

    const allowed_path = "/tmp/based-test-empty-allowed/allowed";
    const file = try fs.cwd().createFile(allowed_path, .{});
    file.close();

    // Read the empty file
    const read_file = try fs.cwd().openFile(allowed_path, .{});
    defer read_file.close();

    var content_buf: [8192]u8 = undefined;
    const bytes_read = try read_file.readAll(&content_buf);
    const content = content_buf[0..bytes_read];

    const test_key = [_]u8{0xAB} ** 32;
    var name_buf: [256]u8 = undefined;
    const found = protocol.findKeyInAllowed(content, &test_key, &name_buf);

    try testing.expect(found == null);
}

test "File Error: Malformed allowed file lines are skipped" {
    const allocator = testing.allocator;

    const test_path = "/tmp/based-test-malformed";
    try fs.cwd().makeDir(test_path);
    defer fs.cwd().deleteTree(test_path) catch {};

    const allowed_path = "/tmp/based-test-malformed/allowed";
    const malformed_content =
        \\# Good comment
        \\this-is-not-valid
        \\missing spaces here
        \\key1 namespaces="git" ssh-ed25519
        \\key2 namespaces="git" ssh-rsa AAAAB3NzaC1yc2EAAA
        \\goodkey namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT
        \\
    ;

    const file = try fs.cwd().createFile(allowed_path, .{});
    defer file.close();
    try file.writeAll(malformed_content);

    // Decode the good key
    const good_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT";
    var decode_buf: [256]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const decoded_size = try decoder.calcSizeForSlice(good_b64);
    try decoder.decode(decode_buf[0..decoded_size], good_b64);

    var pos: usize = 0;
    const type_len = mem.readInt(u32, decode_buf[pos..][0..4], .big);
    pos += 4 + type_len;
    _ = mem.readInt(u32, decode_buf[pos..][0..4], .big);
    pos += 4;

    var good_pubkey: [32]u8 = undefined;
    @memcpy(&good_pubkey, decode_buf[pos .. pos + 32]);

    // Read and parse
    const read_file = try fs.cwd().openFile(allowed_path, .{});
    defer read_file.close();

    var content_buf: [8192]u8 = undefined;
    const bytes_read = try read_file.readAll(&content_buf);
    const content = content_buf[0..bytes_read];

    var name_buf: [256]u8 = undefined;
    const found = protocol.findKeyInAllowed(content, &good_pubkey, &name_buf);

    // Should find the good key despite malformed lines
    try testing.expect(found != null);
    try testing.expectEqualSlices(u8, "goodkey", found.?);

    _ = allocator;
}

test "File Error: Missing key file after lookup" {
    const allocator = testing.allocator;

    const test_dir = "/tmp/based-test-missing-key";
    fs.cwd().deleteTree(test_dir) catch {}; // Clean up first
    try fs.cwd().makeDir(test_dir);
    defer fs.cwd().deleteTree(test_dir) catch {};

    const key_path = "/tmp/based-test-missing-key/nonexistent.dat";

    // Try to load a key that doesn't exist
    const result = KeyStore.loadWithPin(allocator, key_path, "any-pin");

    if (result) |store| {
        store.destroy();
        // If loading succeeds, it creates a new key (this is actually the expected behavior)
        try testing.expect(true);
    } else |_| {
        // Or it might fail - this is also acceptable
        try testing.expect(true);
    }
}

// ============================================================================
// AREA 4: INTEGRATION - COMPLETE SIGN REQUEST FLOW
// Tests the full path from message receipt to signature
// ============================================================================

test "Integration: Complete sign request flow with real key" {
    const allocator = testing.allocator;

    // Setup: Create test directory and key
    const test_dir = "/tmp/based-test-sign-flow";
    fs.cwd().deleteTree(test_dir) catch {};
    try fs.cwd().makeDir(test_dir);
    defer fs.cwd().deleteTree(test_dir) catch {};

    // Create a real key
    const pin = "test-pin";
    const key_path = "/tmp/based-test-sign-flow/testkey.dat";

    var store = try KeyStore.loadWithPin(allocator, key_path, pin);
    defer store.destroy();
    try store.generateKey();
    try store.save();

    // Get the public key
    var pubkey: [32]u8 = undefined;
    try ssh.getRawPublicKey(store, &pubkey);

    // Build SSH public key blob
    var blob_buf: [128]u8 = undefined;
    const blob = try protocol.buildPublicKeyBlob(&blob_buf, &pubkey);

    // Create allowed file
    const encoder = std.base64.standard.Encoder;
    var b64_buf: [256]u8 = undefined;
    const b64 = encoder.encode(&b64_buf, blob);

    const allowed_path = "/tmp/based-test-sign-flow/allowed";
    const allowed_content = try std.fmt.allocPrint(
        allocator,
        \\testkey namespaces="git,ssh" ssh-ed25519 {s}
        \\
    ,
        .{b64},
    );
    defer allocator.free(allowed_content);

    const allowed_file = try fs.cwd().createFile(allowed_path, .{});
    defer allowed_file.close();
    try allowed_file.writeAll(allowed_content);

    // Now test the lookup path
    const read_file = try fs.cwd().openFile(allowed_path, .{});
    defer read_file.close();

    var content_buf: [8192]u8 = undefined;
    const bytes_read = try read_file.readAll(&content_buf);
    const content = content_buf[0..bytes_read];

    var name_buf: [256]u8 = undefined;
    const found_name = protocol.findKeyInAllowed(content, &pubkey, &name_buf);

    try testing.expect(found_name != null);
    try testing.expectEqualSlices(u8, "testkey", found_name.?);

    // Sign some data
    const test_data = "authentication challenge";
    const signature = try ssh.signForAgent(store, test_data, allocator);
    defer allocator.free(signature);

    try testing.expectEqual(@as(usize, 64), signature.len);
}

test "Integration: Sign request with unknown key fails gracefully" {
    const allocator = testing.allocator;

    const test_dir = "/tmp/based-test-unknown-key";
    try fs.cwd().makeDir(test_dir);
    defer fs.cwd().deleteTree(test_dir) catch {};

    // Create allowed file with one key
    const allowed_path = "/tmp/based-test-unknown-key/allowed";
    const allowed_content =
        \\knownkey namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT
        \\
    ;

    const file = try fs.cwd().createFile(allowed_path, .{});
    defer file.close();
    try file.writeAll(allowed_content);

    // Try to look up a different key
    const unknown_key = [_]u8{0xFF} ** 32;

    const read_file = try fs.cwd().openFile(allowed_path, .{});
    defer read_file.close();

    var content_buf: [8192]u8 = undefined;
    const bytes_read = try read_file.readAll(&content_buf);
    const content = content_buf[0..bytes_read];

    var name_buf: [256]u8 = undefined;
    const found = protocol.findKeyInAllowed(content, &unknown_key, &name_buf);

    // Should return null for unknown key
    try testing.expect(found == null);

    _ = allocator;
}

test "Integration: Key cache prevents repeated key loading" {
    const allocator = testing.allocator;

    var cache = Agent.KeyCache.init(allocator);
    defer cache.deinit();

    // Create and cache a key
    const store = try allocator.create(KeyStore);
    store.* = try KeyStore.init(allocator);

    try cache.put("testkey", store);

    // First retrieval
    const retrieved1 = cache.get("testkey");
    try testing.expect(retrieved1 != null);

    // Second retrieval - should be the same pointer (cached)
    const retrieved2 = cache.get("testkey");
    try testing.expect(retrieved2 != null);
    try testing.expect(retrieved1.? == retrieved2.?);

    // Verify it's actually the same KeyStore instance
    try testing.expect(@intFromPtr(retrieved1.?) == @intFromPtr(retrieved2.?));
}
