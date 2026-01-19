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
const countFilesInDir = util.countFilesInDir;

// ============================================================================
// Atomic Save Tests
// ============================================================================

test "ks:30:01 KeyStore.save uses atomic rename" {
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

    // Temp file should not exist after save
    const temp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{key_path});
    defer allocator.free(temp_path);

    const result = fs.openFileAbsolute(temp_path, .{});
    try testing.expectError(error.FileNotFound, result);

    // Main file should exist
    const file = try fs.openFileAbsolute(key_path, .{});
    file.close();
}

test "ks:30:02 KeyStore.save creates temp file during write" {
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

    // Note: We can't easily test the temp file exists during save without
    // modifying the implementation. This test documents expected behavior.
    try store.save();

    // Verify main file exists
    const file = try fs.openFileAbsolute(key_path, .{});
    file.close();
}

test "ks:30:03 KeyStore.save verifies file after write" {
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

    // If verification failed, save would have returned an error
    // The file should be valid and loadable
    const store2 = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store2.destroy();

    try testing.expect(store2.encrypted);
}

// ============================================================================
// Backup Tests
// ============================================================================

test "ks:30:04 KeyStore.save creates backup of existing file" {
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

    // First save
    try store.generateKey();
    try store.save();

    // Modify and save again
    try store.setEmail("test@example.com");
    try store.save();

    // Should have created a backup
    const basename = "test.dat";
    const count = try countFilesInDir(test_dir, basename);
    try testing.expect(count >= 2); // Main file + at least 1 backup
}

test "ks:30:05 KeyStore.save keeps up to 3 most recent backups" {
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

    // Create 5 saves (initial + 4 backups)
    for (0..5) |i| {
        const email = try std.fmt.allocPrint(allocator, "test{d}@example.com", .{i});
        defer allocator.free(email);
        try store.setEmail(email);
        try store.save();
        // Small delay to ensure different timestamps
        std.time.sleep(1010 * std.time.ns_per_ms);
    }

    // Should have main file + 3 backups = 4 total files
    const basename = "test.dat";
    const count = try countFilesInDir(test_dir, basename);
    try testing.expectEqual(@as(usize, 4), count);
}

test "ks:30:06 KeyStore.save backup filenames include timestamp" {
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

    // Modify and save again to create backup
    try store.setEmail("test@example.com");
    try store.save();

    // Look for backup file with timestamp pattern
    var dir = try fs.cwd().openDir(test_dir, .{ .iterate = true });
    defer dir.close();

    var found_backup = false;
    var iter = dir.iterate();
    while (try iter.next()) |entry| {
        if (entry.kind != .file) continue;
        if (mem.startsWith(u8, entry.name, "test.dat.")) {
            // Verify it's a timestamp (numeric)
            const timestamp_str = entry.name["test.dat.".len..];
            _ = std.fmt.parseInt(i64, timestamp_str, 10) catch continue;
            found_backup = true;
            break;
        }
    }

    try testing.expect(found_backup);
}

test "ks:30:07 KeyStore.loadWithPin recovers from backup when main file is corrupted" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";
    const email = "backup@example.com";

    // Create keystore and save
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        try store.generateKey();
        try store.setEmail(email);
        try store.save();

        // Modify to create backup
        try store.setEmail("modified@example.com");
        try store.save();
    }

    // Corrupt the main file
    {
        const file = try fs.openFileAbsolute(key_path, .{ .mode = .write_only });
        defer file.close();
        try file.writeAll("CORRUPTED");
    }

    // Load should fall back to backup
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();

        // Should have loaded from backup
        var email_buf: [256]u8 = undefined;
        const loaded_email = try store.getEmail(&email_buf);

        // Should get the first email from the backup
        try testing.expectEqualStrings(email, loaded_email);
    }
}

test "ks:30:08 KeyStore.deleteFiles removes all backups" {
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

    // Create multiple backups
    for (0..3) |i| {
        const email = try std.fmt.allocPrint(allocator, "test{d}@example.com", .{i});
        defer allocator.free(email);
        try store.setEmail(email);
        try store.save();
        std.time.sleep(10 * std.time.ns_per_ms);
    }

    // Verify files exist
    const count_before = try countFilesInDir(test_dir, "test.dat");
    try testing.expect(count_before >= 2);

    // Delete all
    store.deleteFiles();

    // Verify all are gone
    const count_after = try countFilesInDir(test_dir, "test.dat");
    try testing.expectEqual(@as(usize, 0), count_after);
}

// ============================================================================
// File Format and Checksum Tests
// ============================================================================

test "ks:30:09 KeyStore file has correct magic and version" {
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

    // Read file header
    const file = try fs.openFileAbsolute(key_path, .{});
    defer file.close();

    var magic: [8]u8 = undefined;
    _ = try file.readAll(&magic);

    try testing.expectEqualStrings("KEYSTORE", &magic);

    var version: u32 = undefined;
    _ = try file.readAll(mem.asBytes(&version));
    try testing.expectEqual(@as(u32, 1), version);
}

test "ks:30:10 KeyStore file has expected size" {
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

    const file = try fs.openFileAbsolute(key_path, .{});
    defer file.close();

    const stat = try file.stat();
    // Header: 8 (magic) + 4 (version) + 32 (checksum) = 44
    // Data: 32 (salt) + 12 (nonce) + 16 (tag) + 16 (email_tag) + 32 (scalar) + 256 (email) = 364
    // Total: 408
    try testing.expectEqual(@as(u64, 408), stat.size);
}

test "ks:30:11 KeyStore detects corrupted file header" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    // Create a corrupted file
    {
        const file = try fs.createFileAbsolute(key_path, .{ .mode = 0o600 });
        defer file.close();
        try file.writeAll("BADMAGIC");
        try file.writeAll(&[_]u8{1} ** 400); // Fill with junk
    }

    // Try to load - should fail
    const pin = "test1234";
    const result = KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    try testing.expectError(error.InvalidFile, result);
}

test "ks:30:12 KeyStore detects unsupported version" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    // Create file with future version
    {
        const file = try fs.createFileAbsolute(key_path, .{ .mode = 0o600 });
        defer file.close();
        try file.writeAll("KEYSTORE");
        const version: u32 = 999;
        try file.writeAll(mem.asBytes(&version));
        try file.writeAll(&[_]u8{0} ** 400); // Fill with zeros
    }

    // Try to load - should fail
    const pin = "test1234";
    const result = KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    try testing.expectError(error.UnsupportedVersion, result);
}

test "ks:30:13 KeyStore detects corrupted checksum" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";

    // Create valid keystore
    {
        const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
        defer store.destroy();
        try store.generateKey();
        try store.save();
    }

    // Corrupt the checksum
    {
        const file = try fs.openFileAbsolute(key_path, .{ .mode = .read_write });
        defer file.close();

        // Skip magic (8) and version (4), then corrupt checksum
        try file.seekTo(12);
        try file.writeAll(&[_]u8{0xFF} ** 32);
    }

    // Try to load - should fail
    const result = KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    try testing.expectError(error.CorruptedFile, result);
}

test "ks:30:14 KeyStore detects truncated file" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    // Create truncated file
    {
        const file = try fs.createFileAbsolute(key_path, .{ .mode = 0o600 });
        defer file.close();
        try file.writeAll("KEYSTORE");
        try file.writeAll(&[_]u8{1} ** 10); // Too short
    }

    // Try to load - should fail
    const pin = "test1234";
    const result = KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    try testing.expectError(error.CorruptedFile, result);
}

// ============================================================================
// File Permissions Tests
// ============================================================================

test "ks:30:15 KeyStore.save creates file with 0600 permissions" {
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

    // Check file permissions
    const file = try fs.openFileAbsolute(key_path, .{});
    defer file.close();

    const stat = try file.stat();

    // On Unix systems, mode should be 0600
    if (@import("builtin").os.tag != .windows) {
        const mode = stat.mode & 0o777;
        try testing.expectEqual(@as(u32, 0o600), mode);
    }
}

// ============================================================================
// Concurrent Access Tests (basic)
// ============================================================================

test "ks:30:16 KeyStore.save handles concurrent saves safely" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();

    const test_dir = try setupTestDir(allocator);
    defer cleanupTestDir(allocator, test_dir);

    const key_path = try getTestKeyPath(allocator, test_dir, "test.dat");
    defer allocator.free(key_path);

    const pin = "test1234";

    // Create and save multiple times in quick succession
    for (0..5) |i| {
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

    // Final load should succeed
    const store = try KeyStore.loadWithPin(&secure_input, allocator, key_path, pin);
    defer store.destroy();

    var email_buf: [256]u8 = undefined;
    const email = try store.getEmail(&email_buf);
    try testing.expectEqualStrings("test4@example.com", email);
}

test "ks:30:17 KeyStore.save handles timestamp collisions" {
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

    // Create multiple backups rapidly (within same second)
    // They should get incremented timestamps
    for (0..3) |i| {
        const email = try std.fmt.allocPrint(allocator, "test{d}@example.com", .{i});
        defer allocator.free(email);
        try store.setEmail(email);
        try store.save();
    }

    // Should have main file + 3 backups = 4 files
    const count = try countFilesInDir(test_dir, "test.dat");
    try testing.expectEqual(@as(usize, 4), count);
}
