const std = @import("std");
const testing = std.testing;
const fs = std.fs;
const mem = std.mem;
const crypto = std.crypto;

const based = @import("based");
const KeyStore = based.KeyStore;
const SecureInput = based.SecureInput;

const util = @import("util.zig");
const setupTestDir = util.setupTestDir;
const cleanupTestDir = util.cleanupTestDir;
const getTestKeyPath = util.getTestKeyPath;

// ============================================================================
// Lock/Unlock Tests
// ============================================================================

test "ks:20:01 KeyStore.lock encrypts secp256k1 scalar" {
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

    // Copy original key
    var original_key: [32]u8 = undefined;
    @memcpy(&original_key, store.secp256k1_scalar);

    // Lock should encrypt
    try testing.expect(!store.encrypted);
    _ = try store.lock();
    try testing.expect(store.encrypted);

    // Verify key was modified (encrypted)
    try testing.expect(!mem.eql(u8, &original_key, store.secp256k1_scalar));
}

test "ks:20:02 KeyStore.unlock decrypts secp256k1 scalar" {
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

    // Copy original key
    var original_key: [32]u8 = undefined;
    @memcpy(&original_key, store.secp256k1_scalar);

    // Lock and unlock
    _ = try store.lock();
    try store.unlock();

    // Verify key was restored
    try testing.expect(!store.encrypted);
    try testing.expectEqualSlices(u8, &original_key, store.secp256k1_scalar);
}

test "ks:20:03 KeyStore.lock encrypts email separately" {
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

    // Copy original email
    var original_email: [256]u8 = undefined;
    @memcpy(&original_email, store.email);

    // Lock should encrypt email
    _ = try store.lock();

    // Verify email was modified (encrypted)
    try testing.expect(!mem.eql(u8, &original_email, store.email));

    // Unlock and verify email is restored
    try store.unlock();
    try testing.expectEqualSlices(u8, &original_email, store.email);
}

test "ks:20:04 KeyStore.lock returns authentication tag" {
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

    const tag = try store.lock();

    // Verify tag is stored correctly
    try testing.expectEqualSlices(u8, &tag, store.tag);

    // Verify tag is non-zero
    var all_zeros = true;
    for (tag) |byte| {
        if (byte != 0) {
            all_zeros = false;
            break;
        }
    }
    try testing.expect(!all_zeros);
}

test "ks:20:05 KeyStore.lock fails when already encrypted" {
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

    // Second lock should fail
    const result = store.lock();
    try testing.expectError(error.AlreadyEncrypted, result);
}

test "ks:20:06 KeyStore.unlock is idempotent when not encrypted" {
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

    // Unlock when not encrypted should be no-op
    try store.unlock();
    try testing.expect(!store.encrypted);
}

test "ks:20:07 KeyStore.unlock fails with corrupted tag" {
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

    // Corrupt the tag
    store.tag[0] ^= 0xFF;

    // Unlock should fail
    const result = store.unlock();
    try testing.expectError(error.DecryptionFailed, result);
}

// ============================================================================
// Ed25519 Derivation Tests
// ============================================================================

test "ks:20:08 KeyStore.deriveEd25519 generates keypair from scalar" {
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

    try testing.expect(!store.ed25519_derived);
    try store.deriveEd25519();
    try testing.expect(store.ed25519_derived);

    // Verify keys are non-zero
    var seed_zero = true;
    for (store.ed25519_seed.*) |byte| {
        if (byte != 0) {
            seed_zero = false;
            break;
        }
    }
    try testing.expect(!seed_zero);

    var public_zero = true;
    for (store.ed25519_public.*) |byte| {
        if (byte != 0) {
            public_zero = false;
            break;
        }
    }
    try testing.expect(!public_zero);
}

test "ks:20:09 KeyStore.deriveEd25519 is idempotent" {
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

    // Copy keys
    var seed_copy: [32]u8 = undefined;
    var secret_copy: [64]u8 = undefined;
    var public_copy: [32]u8 = undefined;
    @memcpy(&seed_copy, store.ed25519_seed);
    @memcpy(&secret_copy, store.ed25519_secret);
    @memcpy(&public_copy, store.ed25519_public);

    // Derive again
    try store.deriveEd25519();

    // Keys should be unchanged
    try testing.expectEqualSlices(u8, &seed_copy, store.ed25519_seed);
    try testing.expectEqualSlices(u8, &secret_copy, store.ed25519_secret);
    try testing.expectEqualSlices(u8, &public_copy, store.ed25519_public);
}

test "ks:20:10 KeyStore.deriveEd25519 fails when encrypted" {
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

    const result = store.deriveEd25519();
    try testing.expectError(error.OperationOnEncryptedKey, result);
}

test "ks:20:11 KeyStore.zeroEd25519 clears derived keys" {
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

    store.zeroEd25519();

    // Verify keys are zeroed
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

test "ks:20:12 KeyStore.deriveEd25519 produces deterministic keys" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const pin = "test1234";

    // Create two keystores with the same scalar
    var public_key1: [32]u8 = undefined;
    var public_key2: [32]u8 = undefined;

    {
        const key_path1 = try getTestKeyPath(allocator, test_dir, "test1.dat");
        defer allocator.free(key_path1);

        const store1 = try KeyStore.loadWithPin(&secure_input, allocator, key_path1, pin);
        defer store1.destroy();

        try store1.generateKey();

        // Manually set a known scalar
        @memset(store1.secp256k1_scalar, 0);
        store1.secp256k1_scalar[0] = 0x42;

        try store1.deriveEd25519();
        @memcpy(&public_key1, store1.ed25519_public);
    }

    {
        const key_path2 = try getTestKeyPath(allocator, test_dir, "test2.dat");
        defer allocator.free(key_path2);

        const store2 = try KeyStore.loadWithPin(&secure_input, allocator, key_path2, pin);
        defer store2.destroy();

        // Set the same scalar
        @memset(store2.secp256k1_scalar, 0);
        store2.secp256k1_scalar[0] = 0x42;

        try store2.deriveEd25519();
        @memcpy(&public_key2, store2.ed25519_public);
    }

    // Keys should be identical
    try testing.expectEqualSlices(u8, &public_key1, &public_key2);
}

// ============================================================================
// JIT Exposure Pattern Tests
// ============================================================================

test "ks:20:13 KeyStore operations preserve encrypted state" {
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

    // Operations should preserve encrypted state
    try store.setEmail("test@example.com");
    try testing.expect(store.encrypted);

    var email_buf: [256]u8 = undefined;
    _ = try store.getEmail(&email_buf);
    try testing.expect(store.encrypted);
}

test "ks:20:14 KeyStore operations work from unlocked state" {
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

    // Operations should work and not change state
    try store.setEmail("test@example.com");
    try testing.expect(!store.encrypted);

    var email_buf: [256]u8 = undefined;
    _ = try store.getEmail(&email_buf);
    try testing.expect(!store.encrypted);
}

test "ks:20:15 KeyStore.save preserves encrypted state" {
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

    // Save from unlocked state
    try testing.expect(!store.encrypted);
    try store.save();
    try testing.expect(!store.encrypted);

    // Lock and save
    _ = try store.lock();
    try store.setEmail("test@example.com");
    try testing.expect(store.encrypted);
    try store.save();
    try testing.expect(store.encrypted);
}

// ============================================================================
// PIN and Key Derivation Tests
// ============================================================================

test "ks:20:16 KeyStore.deriveKey produces consistent output" {
    const pin = "test1234";
    var salt: [32]u8 = undefined;
    @memset(&salt, 0x42);

    var key1: [32]u8 = undefined;
    var key2: [32]u8 = undefined;

    try KeyStore.deriveKey(pin, salt, &key1);
    try KeyStore.deriveKey(pin, salt, &key2);

    try testing.expectEqualSlices(u8, &key1, &key2);
}

test "ks:20:17 KeyStore.deriveKey produces different keys for different PINs" {
    var salt: [32]u8 = undefined;
    @memset(&salt, 0x42);

    var key1: [32]u8 = undefined;
    var key2: [32]u8 = undefined;

    try KeyStore.deriveKey("pin1234", salt, &key1);
    try KeyStore.deriveKey("pin5678", salt, &key2);

    try testing.expect(!mem.eql(u8, &key1, &key2));
}

test "KeyStore.deriveKey produces different keys for different salts" {
    const pin = "test1234";

    var salt1: [32]u8 = undefined;
    var salt2: [32]u8 = undefined;
    @memset(&salt1, 0x42);
    @memset(&salt2, 0x99);

    var key1: [32]u8 = undefined;
    var key2: [32]u8 = undefined;

    try KeyStore.deriveKey(pin, salt1, &key1);
    try KeyStore.deriveKey(pin, salt2, &key2);

    try testing.expect(!mem.eql(u8, &key1, &key2));
}

test "ks:20:18 KeyStore.deriveKey rejects short PINs" {
    const salt: [32]u8 = undefined;
    var key: [32]u8 = undefined;

    const result = KeyStore.deriveKey("123", salt, &key);
    try testing.expectError(error.PinTooShort, result);
}
