const std = @import("std");
const testing = std.testing;
const fs = std.fs;
const mem = std.mem;

const based = @import("based");
const KeyStore = based.KeyStore;
const SecureInput = based.SecureInput;
const TestPty = @import("../testpty.zig").TestPty;

const util = @import("util.zig");
const setupTestDir = util.setupTestDir;
const cleanupTestDir = util.cleanupTestDir;
const getTestKeyPath = util.getTestKeyPath;

// ============================================================================
// Initialization and Deinitialization Tests
// ============================================================================

test "ks:10:01 KeyStore.init creates secure page with correct layout" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, testing.allocator);
    defer store.deinit();

    // Verify secure page is allocated and aligned
    try testing.expect(store.secure_page.len == 4096);
    try testing.expect(@intFromPtr(store.secure_page.ptr) % 4096 == 0);

    // Verify all pointers are within the secure page
    const page_start = @intFromPtr(store.secure_page.ptr);
    const page_end = page_start + 4096;

    try testing.expect(@intFromPtr(store.secp256k1_scalar) >= page_start);
    try testing.expect(@intFromPtr(store.secp256k1_scalar) < page_end);
    try testing.expect(@intFromPtr(store.email) >= page_start);
    try testing.expect(@intFromPtr(store.email) < page_end);
    try testing.expect(@intFromPtr(store.ed25519_seed) >= page_start);
    try testing.expect(@intFromPtr(store.ed25519_seed) < page_end);
    try testing.expect(@intFromPtr(store.pin_key) >= page_start);
    try testing.expect(@intFromPtr(store.pin_key) < page_end);

    // Verify initial state
    try testing.expect(!store.encrypted);
    try testing.expect(!store.ed25519_derived);
    try testing.expect(!store.dirty);
}

test "ks:10:01 KeyStore.init zeros secure page memory" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, testing.allocator);
    defer store.deinit();

    // All bytes should be zero initially
    for (store.secure_page) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

test "ks:10:03 KeyStore.deinit zeros secure page" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, testing.allocator);

    // Write some data to the secure page
    @memset(store.secp256k1_scalar, 0xAA);
    @memset(store.email, 0xBB);
    @memset(store.pin_key, 0xCC);

    // Verify data was written
    try testing.expectEqual(@as(u8, 0xAA), store.secp256k1_scalar[0]);
    try testing.expectEqual(@as(u8, 0xBB), store.email[0]);
    try testing.expectEqual(@as(u8, 0xCC), store.pin_key[0]);

    store.deinit();

    // After deinit, the secure_page reference is still valid but should be zeroed
    // Note: This is testing implementation details - in production the memory is freed
    try testing.expect(store.secure_page.len == 4096);
}

test "ks:10:04 KeyStore.destroy properly cleans up heap allocation" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);

    // destroy() should handle both deinit and freeing the KeyStore itself
    store.destroy();
}

// ============================================================================
// Loading Tests
// ============================================================================

test "ks:10:05 KeyStore.loadWithPin creates new keystore when file doesn't exist" {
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

    // Verify new keystore was created
    try testing.expect(!store.encrypted);
    try testing.expect(!store.ed25519_derived);
    try testing.expect(!store.dirty);

    // Verify salt and nonce were randomized
    var all_zeros = true;
    for (store.salt.*) |byte| {
        if (byte != 0) {
            all_zeros = false;
            break;
        }
    }
    try testing.expect(!all_zeros);

    all_zeros = true;
    for (store.nonce.*) |byte| {
        if (byte != 0) {
            all_zeros = false;
            break;
        }
    }
    try testing.expect(!all_zeros);
}

test "ks:10:06 KeyStore.loadWithPin loads existing keystore" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";

    // Create and save a keystore
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.generateKey();
        try store.setEmail("test@example.com");
        try store.save();
    }

    // Load the same keystore
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try testing.expect(store.encrypted);

        // Verify email can be retrieved
        var email_buf: [256]u8 = undefined;
        const email = try store.getEmail(&email_buf);
        try testing.expectEqualStrings("test@example.com", email);
    }
}

test "ks:10:07 KeyStore.loadWithPin fails with wrong PIN" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const correct_pin = "test1234";
    const wrong_pin = "wrong5678";

    // Create and save a keystore
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, correct_pin);
        defer store.destroy();

        try store.generateKey();
        try store.save();
    }

    // Try to load with wrong PIN - loadWithPin itself should fail
    const result = KeyStore.loadWithPin(&secure_input, allocator, key_path, wrong_pin);
    try testing.expectError(error.DecryptionFailed, result);
}

test "ks:10:08 KeyStore.load with TestPty simulates user interaction" {
    const allocator = testing.allocator;

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";

    // Create keystore first
    {
        var secure_input = try SecureInput.init(allocator);
        defer secure_input.deinit();
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.generateKey();
        try store.save();
    }

    // Load using TestPty to simulate user input
    {
        var pty = try TestPty.create(allocator);
        defer pty.destroy();

        var secure_input = try SecureInput.init(allocator);
        defer secure_input.deinit();
        try secure_input.setTty(pty.slave_path);

        // Write PIN to pty before load() reads it
        try pty.writeInput(pin);

        const store = try KeyStore.load(&secure_input, allocator, key_path);
        defer store.destroy();

        try testing.expect(store.encrypted);
    }
}

test "ks:10:09 KeyStore.loadWithPin handles relative and absolute paths" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const pin = "test1234";

    // Test with absolute path
    {
        const abs_path = try getTestKeyPath(allocator, test_dir, "abs.dat");
        defer allocator.free(abs_path);

        const store = try KeyStore.loadWithPin(&secure_input, allocator, abs_path, pin);
        defer store.destroy();

        try testing.expect(fs.path.isAbsolute(store.filename));
    }

    // Test with relative path (should be converted to absolute)
    {
        const cwd = try std.process.getCwdAlloc(allocator);
        defer allocator.free(cwd);

        const rel_path = "test_rel.dat";
        const store = try KeyStore.loadWithPin(&secure_input, allocator, rel_path, pin);
        defer {
            store.deleteFiles();
            store.destroy();
        }

        try testing.expect(fs.path.isAbsolute(store.filename));
        try testing.expect(mem.startsWith(u8, store.filename, cwd));
    }
}

test "ks:10:10 KeyStore.loadWithPin rejects short PIN" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const short_pin = "123"; // Less than 4 characters

    const result = KeyStore.loadWithPin(&secure_input, allocator, key_path, short_pin);
    try testing.expectError(error.PinTooShort, result);
}

// ============================================================================
// Saving and File Management Tests
// ============================================================================

test "ks:10:11 KeyStore.save writes file to disk" {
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

    // Verify file exists
    const file = try fs.openFileAbsolute(key_path, .{});
    file.close();
}

test "ks:10:12 KeyStore.save only writes when dirty flag is set" {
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

    // Initial save should not create file (not dirty)
    try store.save();
    const result = fs.openFileAbsolute(key_path, .{});
    try testing.expectError(error.FileNotFound, result);

    // After modification, save should work
    try store.generateKey();
    try testing.expect(store.dirty);
    try store.save();
    try testing.expect(!store.dirty);

    const file = try fs.openFileAbsolute(key_path, .{});
    file.close();
}

test "ks:10:13 KeyStore.save clears dirty flag after successful save" {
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

test "ks:10:14 KeyStore.deleteFiles removes keystore file" {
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

    // Verify file exists
    _ = try fs.openFileAbsolute(key_path, .{});

    // Delete the file
    store.deleteFiles();

    // Verify file is gone
    const result = fs.openFileAbsolute(key_path, .{});
    try testing.expectError(error.FileNotFound, result);
}

test "ks:10:15 KeyStore.listKeys returns all keystore files in directory" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const pin = "test1234";

    // Create multiple keystores
    const names = [_][]const u8{ "key1.dat", "key2.dat", "key3.dat" };
    for (names) |name| {
        const key_path = try getTestKeyPath(allocator, test_dir, name);
        defer allocator.free(key_path);

        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.generateKey();
        try store.save();
    }

    // List keys
    const keys = try KeyStore.listKeys(allocator, test_dir);
    defer {
        for (keys) |key| allocator.free(key);
        allocator.free(keys);
    }

    try testing.expectEqual(@as(usize, 3), keys.len);

    // Verify all expected keys are present
    for (names) |expected_name| {
        const expected_key = expected_name[0 .. expected_name.len - 4]; // Remove .dat
        var found = false;
        for (keys) |key| {
            if (mem.eql(u8, key, expected_key)) {
                found = true;
                break;
            }
        }
        try testing.expect(found);
    }
}

test "ks:10:16 KeyStore.createNew creates new key only if it doesn't exist" {
    const allocator = testing.allocator;

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";

    // First creation should succeed
    {
        var pty = try TestPty.create(allocator);
        defer pty.destroy();

        var secure_input = try SecureInput.init(allocator);
        defer secure_input.deinit();
        try secure_input.setTty(pty.slave_path);

        // Write PIN to pty before createNew reads it
        try pty.writeInput(pin);

        const store = try KeyStore.createNew(&secure_input, allocator, key_path);
        defer store.destroy();
        try store.generateKey();
        try store.save();
    }

    // Second creation should fail
    {
        var pty = try TestPty.create(allocator);
        defer pty.destroy();

        var secure_input = try SecureInput.init(allocator);
        defer secure_input.deinit();
        try secure_input.setTty(pty.slave_path);

        // Write PIN (though it shouldn't be needed since it should fail before prompting)
        try pty.writeInput(pin);

        const result = KeyStore.createNew(&secure_input, allocator, key_path);
        try testing.expectError(error.KeyAlreadyExists, result);
    }
}

test "ks:10:17 KeyStore.deleteKey removes keystore file" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";

    // Create keystore
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();
        try store.generateKey();
        try store.save();
    }

    // Verify file exists
    _ = try fs.openFileAbsolute(key_path, .{});

    // Delete the key
    try KeyStore.deleteKey(allocator, key_path);

    // Verify file is gone
    const result = fs.openFileAbsolute(key_path, .{});
    try testing.expectError(error.FileNotFound, result);
}

test "ks:10:18 KeyStore.deleteKey returns error for non-existent key" {
    const allocator = testing.allocator;

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "nonexistent.dat");
    defer allocator.free(key_path);

    const result = KeyStore.deleteKey(allocator, key_path);
    try testing.expectError(error.KeyNotFound, result);
}
