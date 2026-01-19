const std = @import("std");
const testing = std.testing;
const fs = std.fs;
const mem = std.mem;

const based = @import("based");
const KeyStore = based.KeyStore;
const SecureInput = based.SecureInput;

const util = @import("util.zig");
const setupTestDir = util.setupTestDir;
const cleanupTestDir = util.cleanupTestDir;
const getTestKeyPath = util.getTestKeyPath;

// ============================================================================
// generateKey Tests
// ============================================================================

test "ks:40:01 KeyStore.generateKey creates random key" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.generateKey();

    // Verify key is non-zero
    var all_zeros = true;
    for (store.secp256k1_scalar.*) |byte| {
        if (byte != 0) {
            all_zeros = false;
            break;
        }
    }
    try testing.expect(!all_zeros);
}

test "ks:40:02 KeyStore.generateKey sets dirty flag" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try testing.expect(!store.dirty);
    try store.generateKey();
    try testing.expect(store.dirty);
}

test "ks:40:03 KeyStore.generateKey produces unique keys" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const pin = "test1234";

    var key1: [32]u8 = undefined;
    var key2: [32]u8 = undefined;

    {
        const key_path1 = try getTestKeyPath(allocator, test_dir, "test1.dat");
        defer allocator.free(key_path1);

        const store1 = try KeyStore.loadWithPin(&secure_input, allocator, key_path1, pin);
        defer store1.destroy();

        try store1.generateKey();
        @memcpy(&key1, store1.secp256k1_scalar);
    }

    {
        const key_path2 = try getTestKeyPath(allocator, test_dir, "test2.dat");
        defer allocator.free(key_path2);

        const store2 = try KeyStore.loadWithPin(&secure_input, allocator, key_path2, pin);
        defer store2.destroy();

        try store2.generateKey();
        @memcpy(&key2, store2.secp256k1_scalar);
    }

    // Keys should be different
    try testing.expect(!mem.eql(u8, &key1, &key2));
}

test "ks:40:04 KeyStore.generateKey works when encrypted" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.generateKey();
    _ = try store.lock();

    // Generate new key while encrypted
    try store.generateKey();

    // Store should be re-encrypted
    try testing.expect(store.encrypted);
}

test "ks:40:05 KeyStore.generateKey replaces existing key" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    // Generate first key
    try store.generateKey();
    var key1: [32]u8 = undefined;
    @memcpy(&key1, store.secp256k1_scalar);

    // Generate second key
    try store.generateKey();
    var key2: [32]u8 = undefined;
    @memcpy(&key2, store.secp256k1_scalar);

    // Keys should be different
    try testing.expect(!mem.eql(u8, &key1, &key2));
}

// ============================================================================
// setEmail Tests
// ============================================================================

test "ks:40:06 KeyStore.setEmail stores email correctly" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    const email = "test@example.com";
    try store.setEmail(email);

    var email_buf: [256]u8 = undefined;
    const retrieved = try store.getEmail(&email_buf);
    try testing.expectEqualStrings(email, retrieved);
}

test "ks:40:07 KeyStore.setEmail sets dirty flag" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try testing.expect(!store.dirty);
    try store.setEmail("test@example.com");
    try testing.expect(store.dirty);
}

test "ks:40:08 KeyStore.setEmail rejects email longer than 256 bytes" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    const long_email = "a" ** 257 ++ "@example.com";
    const result = store.setEmail(long_email);
    try testing.expectError(error.EmailTooLong, result);
}

test "ks:40:09 KeyStore.setEmail handles empty email" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.setEmail("");

    var email_buf: [256]u8 = undefined;
    const retrieved = try store.getEmail(&email_buf);
    try testing.expectEqualStrings("", retrieved);
}

test "ks:40:10 KeyStore.setEmail works when encrypted" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.generateKey();
    _ = try store.lock();

    const email = "test@example.com";
    try store.setEmail(email);

    // Should still be encrypted
    try testing.expect(store.encrypted);

    var email_buf: [256]u8 = undefined;
    const retrieved = try store.getEmail(&email_buf);
    try testing.expectEqualStrings(email, retrieved);
}

test "ks:40:11 KeyStore.setEmail replaces existing email" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.setEmail("first@example.com");
    try store.setEmail("second@example.com");

    var email_buf: [256]u8 = undefined;
    const retrieved = try store.getEmail(&email_buf);
    try testing.expectEqualStrings("second@example.com", retrieved);
}

test "ks:40:12 KeyStore.setEmail pads with zeros" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    const email = "short@example.com";
    try store.setEmail(email);

    // Check that bytes after email are zero
    for (store.email[email.len..]) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

// ============================================================================
// getEmail Tests
// ============================================================================

test "ks:40:13 KeyStore.getEmail retrieves stored email" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    const email = "test@example.com";
    try store.setEmail(email);

    var email_buf: [256]u8 = undefined;
    const retrieved = try store.getEmail(&email_buf);
    try testing.expectEqualStrings(email, retrieved);
}

test "ks:40:14 KeyStore.getEmail returns empty string when no email set" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    var email_buf: [256]u8 = undefined;
    const retrieved = try store.getEmail(&email_buf);
    try testing.expectEqualStrings("", retrieved);
}

test "ks:40:15 KeyStore.getEmail works when encrypted" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    const email = "test@example.com";
    try store.setEmail(email);
    _ = try store.lock();

    var email_buf: [256]u8 = undefined;
    const retrieved = try store.getEmail(&email_buf);
    try testing.expectEqualStrings(email, retrieved);

    // Should still be encrypted after
    try testing.expect(store.encrypted);
}

test "ks:40:16 KeyStore.getEmail fails with buffer too small" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.setEmail("test@example.com");

    var small_buf: [5]u8 = undefined;
    const result = store.getEmail(&small_buf);
    try testing.expectError(error.BufferTooSmall, result);
}

test "ks:40:17 KeyStore.getEmail returns correct length slice" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    const email = "test@example.com";
    try store.setEmail(email);

    var email_buf: [256]u8 = undefined;
    const retrieved = try store.getEmail(&email_buf);

    try testing.expectEqual(email.len, retrieved.len);
}

// ============================================================================
// Dirty Flag Tests
// ============================================================================

test "ks:40:18 KeyStore.dirty flag is false initially" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try testing.expect(!store.dirty);
}

test "ks:40:19 KeyStore.dirty flag persists after multiple modifications" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.generateKey();
    try testing.expect(store.dirty);

    try store.setEmail("test@example.com");
    try testing.expect(store.dirty);
}

test "ks:40:20 KeyStore.dirty flag cleared after save" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.generateKey();
    try testing.expect(store.dirty);

    try store.save();
    try testing.expect(!store.dirty);
}

test "ks:40:21 KeyStore.dirty flag set again after post-save modification" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    try store.generateKey();
    try store.save();
    try testing.expect(!store.dirty);

    try store.setEmail("test@example.com");
    try testing.expect(store.dirty);
}

// ============================================================================
// Round-trip Tests (operations + persistence)
// ============================================================================

test "ks:40:22 KeyStore round-trip preserves generated key" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    var original_key: [32]u8 = undefined;

    // Create and save
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.generateKey();
        @memcpy(&original_key, store.secp256k1_scalar);
        try store.save();
    }

    // Load and verify
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.unlock();
        try testing.expectEqualSlices(u8, &original_key, store.secp256k1_scalar);
    }
}

test "ks:40:23 KeyStore round-trip preserves email" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const email = "test@example.com";

    // Create and save
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.setEmail(email);
        try store.save();
    }

    // Load and verify
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        var email_buf: [256]u8 = undefined;
        const retrieved = try store.getEmail(&email_buf);
        try testing.expectEqualStrings(email, retrieved);
    }
}

test "ks:40:24 KeyStore round-trip with multiple modifications" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";

    // Create, modify, save multiple times
    for (0..3) |i| {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        if (i == 0) {
            try store.generateKey();
        }

        const email = try std.fmt.allocPrint(allocator, "test{d}@example.com", .{i});
        defer allocator.free(email);

        try store.setEmail(email);
        try store.save();
    }

    // Final verification
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        var email_buf: [256]u8 = undefined;
        const retrieved = try store.getEmail(&email_buf);
        try testing.expectEqualStrings("test2@example.com", retrieved);
    }
}
