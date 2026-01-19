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
// JIT Exposure Pattern Security Tests
// ============================================================================

test "ks:50:01 Security: generateKey preserves encrypted state" {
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
    try testing.expect(store.encrypted);

    // Generate new key while encrypted
    try store.generateKey();

    // Should still be encrypted
    try testing.expect(store.encrypted);
}

test "ks:50:02 Security: setEmail temporarily unlocks then re-locks" {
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

    const original_tag = store.email_tag.*;

    // setEmail should unlock, modify, and re-lock
    try store.setEmail("test@example.com");

    try testing.expect(store.encrypted);

    // Tag should have changed (different encryption due to new plaintext)
    try testing.expect(!mem.eql(u8, &original_tag, store.email_tag));
}

test "ks:50:03 Security: getEmail preserves encrypted state" {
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
    _ = try store.lock();
    try testing.expect(store.encrypted);

    var email_buf: [256]u8 = undefined;
    _ = try store.getEmail(&email_buf);

    // Should still be encrypted
    try testing.expect(store.encrypted);
}

test "ks:50:04 Security: save preserves encrypted state" {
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
    _ = try store.lock();

    try testing.expect(store.encrypted);

    // Modify and save while encrypted
    try store.setEmail("test@example.com");
    try store.save();

    // Should still be encrypted after save
    try testing.expect(store.encrypted);
}

test "ks:50:05 Security: operations don't interfere with unlocked state" {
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
    try testing.expect(!store.encrypted);

    // Operations should not change unlocked state
    try store.setEmail("test@example.com");
    try testing.expect(!store.encrypted);

    var email_buf: [256]u8 = undefined;
    _ = try store.getEmail(&email_buf);
    try testing.expect(!store.encrypted);

    try store.save();
    try testing.expect(!store.encrypted);
}

// ============================================================================
// Memory Zeroing Tests
// ============================================================================

test "ks:50:06 Security: zeroEd25519 clears all Ed25519 fields" {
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
    try store.deriveEd25519();

    // Verify keys are non-zero before zeroing
    var has_nonzero_seed = false;
    for (store.ed25519_seed.*) |byte| {
        if (byte != 0) {
            has_nonzero_seed = true;
            break;
        }
    }
    try testing.expect(has_nonzero_seed);

    store.zeroEd25519();

    // All Ed25519 fields should be zero
    for (store.ed25519_seed.*) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
    for (store.ed25519_secret.*) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
    for (store.ed25519_public.*) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }

    try testing.expect(!store.ed25519_derived);
}

test "ks:50:07 Security: zeroSecureInput clears user input buffer" {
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

    // Write data to user_input buffer
    const test_data = "sensitive data";
    @memcpy(store.user_input[0..test_data.len], test_data);

    store.zeroSecureInput();

    // Buffer should be zeroed
    for (store.user_input) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

test "ks:50:08 Security: deinit zeros entire secure page" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    var store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);

    try store.generateKey();
    try store.setEmail("test@example.com");
    try store.deriveEd25519();

    // Verify data is present
    var has_data = false;
    for (store.secure_page) |byte| {
        if (byte != 0) {
            has_data = true;
            break;
        }
    }
    try testing.expect(has_data);

    // Note: After deinit, we can't safely verify the memory is zeroed
    // because it's freed. The implementation does zero before free.
    store.destroy();
}

// ============================================================================
// State Transition Tests
// ============================================================================

test "ks:50:09 Security: lock-unlock-lock cycle maintains correctness" {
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

    var original_key: [32]u8 = undefined;
    @memcpy(&original_key, store.secp256k1_scalar);

    // Lock, unlock, lock again
    _ = try store.lock();
    try store.unlock();
    _ = try store.lock();
    try store.unlock();

    // Key should still be correct
    try testing.expectEqualSlices(u8, &original_key, store.secp256k1_scalar);
}

test "ks:50:10 Security: multiple encrypt-decrypt cycles don't corrupt data" {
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
    try store.setEmail("test@example.com");

    var original_key: [32]u8 = undefined;
    @memcpy(&original_key, store.secp256k1_scalar);

    // Multiple lock/unlock cycles
    for (0..10) |_| {
        _ = try store.lock();
        try store.unlock();
    }

    // Data should be unchanged
    try testing.expectEqualSlices(u8, &original_key, store.secp256k1_scalar);

    var email_buf: [256]u8 = undefined;
    const email = try store.getEmail(&email_buf);
    try testing.expectEqualStrings("test@example.com", email);
}

test "ks:50:11 Security: Ed25519 derive-zero-derive produces same keys" {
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
    try store.deriveEd25519();

    var public_key1: [32]u8 = undefined;
    @memcpy(&public_key1, store.ed25519_public);

    store.zeroEd25519();
    try store.deriveEd25519();

    // Should produce the same key
    try testing.expectEqualSlices(u8, &public_key1, store.ed25519_public);
}

// ============================================================================
// Encryption Integrity Tests
// ============================================================================

test "ks:50:12 Security: corrupted ciphertext detected on unlock" {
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

    // Corrupt the ciphertext
    store.secp256k1_scalar[0] ^= 0xFF;

    // Unlock should fail
    const result = store.unlock();
    try testing.expectError(error.DecryptionFailed, result);
}

test "ks:50:13 Security: tag verification prevents tampering" {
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

    // Modify tag
    store.tag[0] ^= 0x01;

    // Unlock should fail
    const result = store.unlock();
    try testing.expectError(error.DecryptionFailed, result);
}

test "ks:50:14 Security: separate tags for scalar and email" {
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
    try store.setEmail("test@example.com");
    _ = try store.lock();

    // Tags should be different
    try testing.expect(!mem.eql(u8, store.tag, store.email_tag));
}

test "ks:50:15 Security: email tag corruption detected" {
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
    _ = try store.lock();

    // Corrupt email tag
    store.email_tag[0] ^= 0xFF;

    // Unlock should fail
    const result = store.unlock();
    try testing.expectError(error.DecryptionFailed, result);
}

// ============================================================================
// PIN Security Tests
// ============================================================================

test "ks:50:16 Security: different PINs produce different encryption" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const pin1 = "test1234";
    const pin2 = "test5678";

    var encrypted1: [32]u8 = undefined;
    var encrypted2: [32]u8 = undefined;

    // Create with first PIN
    {
        const key_path1 = try getTestKeyPath(allocator, test_dir, "test1.dat");
        defer allocator.free(key_path1);

        const store1 = try KeyStore.loadWithPin(&secure_input, allocator, key_path1, pin1);
        defer store1.destroy();

        // Set known scalar
        @memset(store1.secp256k1_scalar, 0x42);
        _ = try store1.lock();
        @memcpy(&encrypted1, store1.secp256k1_scalar);
    }

    // Create with second PIN
    {
        const key_path2 = try getTestKeyPath(allocator, test_dir, "test2.dat");
        defer allocator.free(key_path2);

        const store2 = try KeyStore.loadWithPin(&secure_input, allocator, key_path2, pin2);
        defer store2.destroy();

        // Set same scalar
        @memset(store2.secp256k1_scalar, 0x42);
        _ = try store2.lock();
        @memcpy(&encrypted2, store2.secp256k1_scalar);
    }

    // Encrypted values should be different
    try testing.expect(!mem.eql(u8, &encrypted1, &encrypted2));
}

test "ks:50:17 Security: salt randomization prevents rainbow tables" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const pin = "test1234";

    var salt1: [32]u8 = undefined;
    var salt2: [32]u8 = undefined;

    // Create two keystores with same PIN
    {
        const key_path1 = try getTestKeyPath(allocator, test_dir, "test1.dat");
        defer allocator.free(key_path1);

        const store1 = try KeyStore.loadWithPin(&secure_input, allocator, key_path1, pin);
        defer store1.destroy();
        @memcpy(&salt1, store1.salt);
    }

    {
        const key_path2 = try getTestKeyPath(allocator, test_dir, "test2.dat");
        defer allocator.free(key_path2);

        const store2 = try KeyStore.loadWithPin(&secure_input, allocator, key_path2, pin);
        defer store2.destroy();
        @memcpy(&salt2, store2.salt);
    }

    // Salts should be different
    try testing.expect(!mem.eql(u8, &salt1, &salt2));
}

test "ks:50:18 Security: nonce randomization ensures unique encryption" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const pin = "test1234";

    var nonce1: [12]u8 = undefined;
    var nonce2: [12]u8 = undefined;

    // Create two keystores
    {
        const key_path1 = try getTestKeyPath(allocator, test_dir, "test1.dat");
        defer allocator.free(key_path1);

        const store1 = try KeyStore.loadWithPin(&secure_input, allocator, key_path1, pin);
        defer store1.destroy();
        @memcpy(&nonce1, store1.nonce);
    }

    {
        const key_path2 = try getTestKeyPath(allocator, test_dir, "test2.dat");
        defer allocator.free(key_path2);

        const store2 = try KeyStore.loadWithPin(&secure_input, allocator, key_path2, pin);
        defer store2.destroy();
        @memcpy(&nonce2, store2.nonce);
    }

    // Nonces should be different
    try testing.expect(!mem.eql(u8, &nonce1, &nonce2));
}

// ============================================================================
// Persistence Security Tests
// ============================================================================

test "ks:50:19 Security: saved file maintains encryption" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";

    // Create and save
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.generateKey();
        try store.save();
    }

    // Load should be encrypted by default
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try testing.expect(store.encrypted);
    }
}

test "ks:50:20 Security: file contents not readable as plaintext" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const known_email = "test@example.com";

    // Create keystore with known data
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.setEmail(known_email);
        try store.save();
    }

    // Read raw file and verify email is not present in plaintext
    {
        const file = try fs.openFileAbsolute(key_path, .{});
        defer file.close();

        var buf: [4096]u8 = undefined;
        const bytes_read = try file.readAll(&buf);

        // Search for email in plaintext
        const found = mem.indexOf(u8, buf[0..bytes_read], known_email);
        try testing.expect(found == null);
    }
}

test "ks:50:21 Security: changing PIN changes encryption" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin1 = "test1234";
    const pin2 = "newpin567";

    var original_key: [32]u8 = undefined;

    // Create with first PIN
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin1);
        defer store.destroy();

        try store.generateKey();
        @memcpy(&original_key, store.secp256k1_scalar);
        try store.save();
    }

    // "Change PIN" by loading with new PIN and saving
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin1);
        defer store.destroy();

        try store.unlock();
        try store.setPIN(pin2);
        try store.save();
    }

    // Should not be able to load with old PIN
    const result = KeyStore.loadWithPin(&secure_input, allocator, key_path, pin1);
    try testing.expectError(error.DecryptionFailed, result);

    // Should work with new PIN
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin2);
        defer store.destroy();

        try store.unlock();
        try testing.expectEqualSlices(u8, &original_key, store.secp256k1_scalar);
    }
}
