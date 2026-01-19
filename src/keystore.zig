const std = @import("std");
const builtin = @import("builtin");
const crypto = std.crypto;
const mem = std.mem;
const fs = std.fs;
const Ed25519 = crypto.sign.Ed25519;

const cutil = @import("cutil");
const SecureInput = @import("secure_input").SecureInput;
const Bech32 = @import("bech32").Bech32;

// Security protections by platform:
//
// Linux (full protection):
//   - mlock: Prevents swapping secrets to disk
//   - MADV_DONTDUMP: Excludes secrets from core dumps
//   - MADV_WIPEONFORK: Zeros secrets in child processes after fork()
//   - Explicit zeroing on deinit
//   - ChaCha20-Poly1305 encryption at rest
//
// macOS (strong protection with limitations):
//   - mlock: Prevents swapping secrets to disk
//   - setrlimit(RLIMIT_CORE, 0): Disables core dumps entirely for the process
//   - MADV_ZERO_WIRED_PAGES: Zeros wired pages on deallocation
//   - Explicit zeroing on deinit
//   - ChaCha20-Poly1305 encryption at rest
//   - NOTE: Secrets will cross fork() boundaries (no MADV_WIPEONFORK equivalent)
//
// Other platforms (minimal protection):
//   - Explicit zeroing on deinit
//   - ChaCha20-Poly1305 encryption at rest
//   - WARNING: No mlock, secrets can be swapped to disk
//   - WARNING: Secrets may appear in core dumps

const KeyFile = struct {
    magic: [8]u8 = "KEYSTORE".*,
    version: u32 = 1,
    checksum: [32]u8,

    fn computeChecksum(store: *KeyStore) [32]u8 {
        var hasher = crypto.hash.sha2.Sha256.init(.{});

        // These should never be null/invalid if we got here, but be defensive
        if (store.salt.len == 32) hasher.update(store.salt);
        if (store.nonce.len == 12) hasher.update(store.nonce);
        if (store.tag.len == 16) hasher.update(store.tag);
        if (store.email_tag.len == 16) hasher.update(store.email_tag);
        if (store.secp256k1_scalar.len == 32) hasher.update(store.secp256k1_scalar);
        if (store.email.len == 256) hasher.update(store.email);

        var checksum: [32]u8 = undefined;
        hasher.final(&checksum);
        return checksum;
    }

    fn fromKeyStore(store: *KeyStore) KeyFile {
        return KeyFile{
            .checksum = computeChecksum(store),
        };
    }

    fn validateHeader(self: KeyFile) !void {
        if (!mem.eql(u8, &self.magic, "KEYSTORE")) {
            return error.InvalidFile;
        }
        if (self.version != 1) {
            return error.UnsupportedVersion;
        }
    }

    fn verifyChecksum(self: KeyFile, store: *KeyStore) !void {
        // Check that all the pointers we're about to read are actually valid
        // by checking if the secure_page has been properly initialized
        if (store.secure_page.len < 524) {
            return error.CorruptedFile;
        }

        const computed = computeChecksum(store);
        if (!mem.eql(u8, &self.checksum, &computed)) {
            return error.CorruptedFile;
        }
    }

    fn normalizePath(allocator: mem.Allocator, filename: []const u8) ![]const u8 {
        if (fs.path.isAbsolute(filename)) {
            return try allocator.dupe(u8, filename);
        } else {
            // Convert relative to absolute by prepending cwd
            const cwd = try std.process.getCwdAlloc(allocator);
            defer allocator.free(cwd);
            return try fs.path.join(allocator, &[_][]const u8{ cwd, filename });
        }
    }

    fn getDirPath(filename: []const u8) []const u8 {
        return fs.path.dirname(filename) orelse ".";
    }

    fn getBasename(filename: []const u8) []const u8 {
        return fs.path.basename(filename);
    }

    fn openFile(filename: []const u8) !fs.File {
        return try fs.openFileAbsolute(filename, .{});
    }

    fn createFile(filename: []const u8) !fs.File {
        return try fs.createFileAbsolute(filename, .{ .mode = 0o600 });
    }

    fn deleteFile(filename: []const u8) void {
        fs.deleteFileAbsolute(filename) catch {};
    }

    fn openDir(filename: []const u8, flags: fs.Dir.OpenDirOptions) !fs.Dir {
        const dir_path = getDirPath(filename);
        return try fs.openDirAbsolute(dir_path, flags);
    }

    fn findBackupTimestamps(allocator: mem.Allocator, filename: []const u8) ![]i64 {
        const dir_path = getDirPath(filename);
        var iter_dir = try fs.openDirAbsolute(dir_path, .{ .iterate = true });
        defer iter_dir.close();

        var timestamps = std.ArrayList(i64).init(allocator);
        errdefer timestamps.deinit();

        var iter = iter_dir.iterate();
        const basename = getBasename(filename);
        const prefix = try std.fmt.allocPrint(allocator, "{s}.", .{basename});
        defer allocator.free(prefix);

        while (try iter.next()) |entry| {
            if (entry.kind != .file) continue;
            if (!mem.startsWith(u8, entry.name, prefix)) continue;
            if (mem.eql(u8, entry.name, basename)) continue;
            if (mem.endsWith(u8, entry.name, ".tmp")) continue;

            const timestamp_str = entry.name[prefix.len..];
            const timestamp = std.fmt.parseInt(i64, timestamp_str, 10) catch continue;
            try timestamps.append(timestamp);
        }

        // Sort timestamps (newest first)
        mem.sort(i64, timestamps.items, {}, comptime std.sort.desc(i64));

        return timestamps.toOwnedSlice();
    }

    fn cleanupOldBackups(allocator: mem.Allocator, filename: []const u8) !void {
        var backup_list = std.ArrayList(struct { name: []u8, timestamp: i64 }).init(allocator);
        defer {
            for (backup_list.items) |item| {
                allocator.free(item.name);
            }
            backup_list.deinit();
        }

        const dir_path = getDirPath(filename);
        var iter_dir = try fs.openDirAbsolute(dir_path, .{ .iterate = true });
        defer iter_dir.close();

        var iter = iter_dir.iterate();

        const basename = getBasename(filename);
        const prefix = try std.fmt.allocPrint(allocator, "{s}.", .{basename});
        defer allocator.free(prefix);

        while (try iter.next()) |entry| {
            if (entry.kind != .file) continue;
            if (!mem.startsWith(u8, entry.name, prefix)) continue;
            if (mem.eql(u8, entry.name, basename)) continue;
            if (mem.endsWith(u8, entry.name, ".tmp")) continue;

            const timestamp_str = entry.name[prefix.len..];
            const timestamp = std.fmt.parseInt(i64, timestamp_str, 10) catch continue;

            const name_copy = try allocator.dupe(u8, entry.name);
            try backup_list.append(.{ .name = name_copy, .timestamp = timestamp });
        }

        if (backup_list.items.len <= 3) return;

        // Sort by timestamp (newest first)
        const SortContext = struct {
            pub fn lessThan(
                _: void,
                a: @TypeOf(backup_list.items[0]),
                b: @TypeOf(backup_list.items[0]),
            ) bool {
                return a.timestamp > b.timestamp;
            }
        };
        mem.sort(
            @TypeOf(backup_list.items[0]),
            backup_list.items,
            {},
            SortContext.lessThan,
        );

        // Delete all but the 3 most recent
        for (backup_list.items[3..]) |item| {
            iter_dir.deleteFile(item.name) catch {};
        }
    }

    fn deleteWithBackups(allocator: mem.Allocator, filename: []const u8) void {
        // Delete main file
        deleteFile(filename);

        // Delete all backups
        const timestamps = findBackupTimestamps(allocator, filename) catch return;
        defer allocator.free(timestamps);

        const dir_path = getDirPath(filename);
        const basename = getBasename(filename);

        for (timestamps) |timestamp| {
            const backup_name = std.fmt.allocPrint(
                allocator,
                "{s}/{s}.{d}",
                .{ dir_path, basename, timestamp },
            ) catch continue;
            defer allocator.free(backup_name);
            deleteFile(backup_name);
        }

        // Delete temp file if it exists
        const temp_name = std.fmt.allocPrint(
            allocator,
            "{s}.tmp",
            .{filename},
        ) catch return;
        defer allocator.free(temp_name);
        deleteFile(temp_name);
    }

    fn writeToFile(store: *KeyStore, filename: []const u8) !void {
        const keyfile = KeyFile.fromKeyStore(store);

        // Build entire file content in buffer
        var file_buf: [44 + 364]u8 = undefined; // header(44) + data(364)
        defer @memset(&file_buf, 0);

        var pos: usize = 0;

        // Header
        @memcpy(file_buf[pos..][0..8], &keyfile.magic);
        pos += 8;
        @memcpy(file_buf[pos..][0..4], mem.asBytes(&keyfile.version));
        pos += 4;
        @memcpy(file_buf[pos..][0..32], &keyfile.checksum);
        pos += 32;

        // Data
        @memcpy(file_buf[pos..][0..32], store.salt);
        pos += 32;
        @memcpy(file_buf[pos..][0..12], store.nonce);
        pos += 12;
        @memcpy(file_buf[pos..][0..16], store.tag);
        pos += 16;
        @memcpy(file_buf[pos..][0..16], store.email_tag);
        pos += 16;
        @memcpy(file_buf[pos..][0..32], store.secp256k1_scalar);
        pos += 32;
        @memcpy(file_buf[pos..][0..256], store.email);

        // Write entire buffer atomically
        const file = try createFile(filename);
        errdefer {
            file.close();
            deleteFile(filename);
        }

        try file.writeAll(&file_buf);
        try file.sync();
        file.close();
    }

    fn loadFromFile(
        store: *KeyStore,
        filename: []const u8,
        pin: []const u8,
    ) !void {
        const file = try openFile(filename);
        defer file.close();
        // Check file size
        const stat = try file.stat();
        const expected_size = 8 + 4 + 32 + 364; // magic + version + checksum + data
        if (stat.size < expected_size) {
            return error.CorruptedFile;
        }
        // Read header
        var keyfile: KeyFile = undefined;
        if (try file.readAll(&keyfile.magic) != 8) {
            return error.CorruptedFile;
        }

        if (try file.readAll(mem.asBytes(&keyfile.version)) != @sizeOf(u32)) {
            return error.CorruptedFile;
        }

        if (try file.readAll(&keyfile.checksum) != 32) {
            return error.CorruptedFile;
        }
        try keyfile.validateHeader();
        // Read data into temporary buffer
        var data_buf: [364]u8 = undefined;
        defer @memset(&data_buf, 0);
        const bytes_read = try file.readAll(&data_buf);
        if (bytes_read != data_buf.len) {
            return error.CorruptedFile;
        }
        // Copy into secure page
        var pos: usize = 0;
        @memcpy(store.salt, data_buf[pos..][0..32]);
        pos += 32;
        @memcpy(store.nonce, data_buf[pos..][0..12]);
        pos += 12;
        @memcpy(store.tag, data_buf[pos..][0..16]);
        pos += 16;
        @memcpy(store.email_tag, data_buf[pos..][0..16]);
        pos += 16;
        @memcpy(store.secp256k1_scalar, data_buf[pos..][0..32]);
        pos += 32;
        @memcpy(store.email, data_buf[pos..][0..256]);
        // Verify checksum after loading
        try keyfile.verifyChecksum(store);
        store.encrypted = true;
        try KeyStore.deriveKey(pin, store.salt.*, store.pin_key);
    }

    fn loadWithBackups(
        store: *KeyStore,
        allocator: mem.Allocator,
        filename: []const u8,
        pin: []const u8,
    ) !void {
        // Try main file first
        loadFromFile(store, filename, pin) catch |err| {
            // Try backups
            const timestamps = findBackupTimestamps(allocator, filename) catch return err;
            defer allocator.free(timestamps);

            if (timestamps.len == 0) return err;

            for (timestamps) |timestamp| {
                const backup_name = try std.fmt.allocPrint(
                    allocator,
                    "{s}.{d}",
                    .{ filename, timestamp },
                );
                defer allocator.free(backup_name);

                loadFromFile(store, backup_name, pin) catch continue;
                return; // Success
            }

            return err;
        };
    }

    fn save(store: *KeyStore, allocator: mem.Allocator, filename: []const u8) !void {
        // Acquire exclusive lock on the main file (or create lock file if main doesn't exist)
        const lock_path = try std.fmt.allocPrint(allocator, "{s}.lock", .{filename});
        defer allocator.free(lock_path);

        const lock_file = try fs.createFileAbsolute(lock_path, .{
            .read = true,
            .truncate = false,
            .exclusive = false,
        });
        defer {
            lock_file.close();
            deleteFile(lock_path);
        }

        // Acquire exclusive lock
        if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
            try lock_file.lock(.exclusive);
        }
        defer if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
            lock_file.unlock();
        };

        // Check if file exists for backup
        const file_exists = blk: {
            fs.accessAbsolute(filename, .{}) catch |err| {
                if (err == error.FileNotFound) {
                    break :blk false;
                }
                return err;
            };
            break :blk true;
        };

        if (file_exists) {
            // Create timestamped backup
            var timestamp = std.time.timestamp();
            var backup_name = try std.fmt.allocPrint(
                allocator,
                "{s}.{d}",
                .{ filename, timestamp },
            );
            errdefer allocator.free(backup_name);

            // If backup already exists, increment timestamp until we find an unused one
            while (true) {
                fs.accessAbsolute(backup_name, .{}) catch |err| {
                    if (err == error.FileNotFound) break;
                    allocator.free(backup_name);
                    return err;
                };

                // File exists, try next timestamp
                allocator.free(backup_name);
                timestamp += 1;
                backup_name = try std.fmt.allocPrint(
                    allocator,
                    "{s}.{d}",
                    .{ filename, timestamp },
                );
            }
            defer allocator.free(backup_name);

            // Copy existing file to backup - ignore if file was deleted
            fs.copyFileAbsolute(filename, backup_name, .{}) catch |err| {
                if (err != error.FileNotFound) return err;
            };
        }

        // Write to temp file
        const temp_filename = try std.fmt.allocPrint(allocator, "{s}.tmp", .{filename});
        defer allocator.free(temp_filename);

        try writeToFile(store, temp_filename);

        // Verify temp file
        verify(temp_filename) catch |err| {
            deleteFile(temp_filename);
            return err;
        };

        // Atomically replace the main file
        fs.renameAbsolute(temp_filename, filename) catch |err| {
            deleteFile(temp_filename);
            return err;
        };

        // Clean up old backups - keep only 3 most recent
        try cleanupOldBackups(allocator, filename);
    }

    fn verify(filename: []const u8) !void {
        const file = try openFile(filename);
        defer file.close();

        // Read header
        var keyfile: KeyFile = undefined;
        if (try file.readAll(&keyfile.magic) != 8) return error.CorruptedFile;
        if (try file.readAll(
            mem.asBytes(&keyfile.version),
        ) != @sizeOf(u32)) return error.CorruptedFile;
        if (try file.readAll(&keyfile.checksum) != 32) return error.CorruptedFile;

        try keyfile.validateHeader();

        // Read and verify data checksum
        var buf: [512]u8 = undefined;
        var hasher = crypto.hash.sha2.Sha256.init(.{});

        while (true) {
            const n = try file.read(&buf);
            if (n == 0) break;
            hasher.update(buf[0..n]);
        }

        var computed: [32]u8 = undefined;
        hasher.final(&computed);

        if (!mem.eql(u8, &keyfile.checksum, &computed)) {
            return error.CorruptedFile;
        }
    }

    fn listKeys(allocator: mem.Allocator, dir_path: []const u8) ![][]const u8 {
        var dir = try fs.cwd().openDir(dir_path, .{ .iterate = true });
        defer dir.close();

        var key_list = std.ArrayList([]const u8).init(allocator);
        errdefer {
            for (key_list.items) |name| allocator.free(name);
            key_list.deinit();
        }

        var iter = dir.iterate();
        while (try iter.next()) |entry| {
            if (entry.kind != .file) continue;
            if (!mem.endsWith(u8, entry.name, ".dat")) continue;
            if (mem.indexOf(u8, entry.name, ".dat.") != null) continue;
            if (mem.endsWith(u8, entry.name, ".tmp")) continue;
            const name_len = entry.name.len - 4;
            const key_name = try allocator.dupe(u8, entry.name[0..name_len]);
            try key_list.append(key_name);
        }

        return key_list.toOwnedSlice();
    }

    fn createNewKey(
        input: *SecureInput,
        allocator: mem.Allocator,
        filename: []const u8,
    ) !*KeyStore {
        const normalized = try normalizePath(allocator, filename);
        defer allocator.free(normalized);

        if (fs.accessAbsolute(normalized, .{})) |_| {
            return error.KeyAlreadyExists;
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }

        return try KeyStore.load(input, allocator, normalized);
    }

    fn deleteKey(allocator: mem.Allocator, filename: []const u8) !void {
        fs.accessAbsolute(filename, .{}) catch |err| {
            if (err == error.FileNotFound) return error.KeyNotFound;
            return err;
        };
        deleteWithBackups(allocator, filename);
    }
};

pub const KeyStore = struct {
    allocator: mem.Allocator,
    filename: []const u8,
    secure_page: []align(4096) u8,

    // Pointers into secure_page
    secp256k1_scalar: *[32]u8, // [0..32]
    email: *[256]u8, // [32..288]
    ed25519_seed: *[32]u8, // [288..320]
    ed25519_secret: *[64]u8, // [320..384]
    ed25519_public: *[32]u8, // [384..416]
    pin_key: *[32]u8, // [416..448]
    salt: *[32]u8, // [448..480]
    nonce: *[12]u8, // [480..492]
    tag: *[16]u8, // [492..508]
    email_tag: *[16]u8, // [508..524]
    user_input: *[256]u8, // [524..780]
    workspace: *[128]u8, // [780..908]
    dirty: bool,
    secure_input: *SecureInput,

    encrypted: bool,
    ed25519_derived: bool,

    pub fn init(secure_input: *SecureInput, allocator: mem.Allocator) !KeyStore {
        const secure_page = try allocator.alignedAlloc(u8, 4096, 4096);
        errdefer allocator.free(secure_page);

        @memset(secure_page, 0);

        const store = KeyStore{
            .allocator = allocator,
            .filename = &[_]u8{},
            .secure_page = secure_page,
            .secp256k1_scalar = @ptrCast(secure_page[0..32]),
            .email = @ptrCast(secure_page[32..288]),
            .ed25519_seed = @ptrCast(secure_page[288..320]),
            .ed25519_secret = @ptrCast(secure_page[320..384]),
            .ed25519_public = @ptrCast(secure_page[384..416]),
            .pin_key = @ptrCast(secure_page[416..448]),
            .salt = @ptrCast(secure_page[448..480]),
            .nonce = @ptrCast(secure_page[480..492]),
            .tag = @ptrCast(secure_page[492..508]),
            .email_tag = @ptrCast(secure_page[508..524]),
            .user_input = @ptrCast(secure_page[524..780]),
            .workspace = @ptrCast(secure_page[780..908]),
            .encrypted = false,
            .ed25519_derived = false,
            .dirty = false,
            .secure_input = secure_input,
        };

        if (builtin.os.tag == .linux) {
            const addr: usize = @intFromPtr(secure_page.ptr);
            const result = std.os.linux.syscall2(.mlock, addr, 4096);
            if (@as(isize, @bitCast(result)) < 0) {
                const err = @as(isize, @bitCast(result));
                if (err != -1 and err != -12) {
                    return error.MlockFailed;
                }
                // mlock failed - secrets may be swapped to disk
                const stderr = std.io.getStdErr().writer();
                stderr.writeAll(
                    "WARNING: Failed to mlock secure page\n",
                ) catch {};
            }
            // Prevent core dumps from including this memory
            const MADV_DONTDUMP = 16;
            _ = std.os.linux.syscall3(.madvise, addr, 4096, MADV_DONTDUMP);
            // Prevent secrets from crossing fork boundaries
            const MADV_WIPEONFORK = 18;
            _ = std.os.linux.syscall3(.madvise, addr, 4096, MADV_WIPEONFORK);
        } else if (builtin.os.tag == .macos) {
            // macOS doesn't have MADV_DONTDUMP or MADV_WIPEONFORK equivalents
            // Instead, disable core dumps entirely for the process
            const addr_ptr: *const anyopaque = @ptrCast(secure_page.ptr);
            const stderr = std.io.getStdErr().writer();
            // Lock memory to prevent swapping
            if (cutil.mlock(addr_ptr, 4096) != 0) {
                stderr.writeAll(
                    "WARNING: Failed to mlock secure page\n",
                ) catch {};
            }
            // Disable core dumps - best effort, non-fatal if it fails
            var no_core = cutil.rlimit{
                .rlim_cur = 0,
                .rlim_max = 0,
            };
            if (cutil.setrlimit(cutil.RLIMIT_CORE, &no_core) != 0) {
                stderr.writeAll(
                    "WARNING: Failed to disable core dumps\n",
                ) catch {};
            }
            // Use MADV_ZERO_WIRED_PAGES to zero wired pages on dealloc
            if (cutil.madvise(addr_ptr, 4096, cutil.MADV_ZERO_WIRED_PAGES) != 0) {
                stderr.writeAll(
                    "WARNING: Failed to set MADV_ZERO_WIRED_PAGES\n",
                ) catch {};
            }
        }

        return store;
    }

    pub fn deinit(self: *KeyStore) void {
        @memset(self.secure_page, 0);

        if (builtin.os.tag == .linux) {
            const addr: usize = @intFromPtr(self.secure_page.ptr);
            _ = std.os.linux.syscall2(.munlock, addr, 4096);
        } else if (builtin.os.tag == .macos) {
            const addr_ptr: *const anyopaque = @ptrCast(self.secure_page.ptr);
            _ = cutil.munlock(addr_ptr, 4096);
        }

        self.allocator.free(self.secure_page);
        if (self.filename.len > 0) {
            self.allocator.free(self.filename);
        }
    }

    pub fn lock(self: *KeyStore) ![16]u8 {
        if (self.encrypted) return error.AlreadyEncrypted;

        var result_tag: [16]u8 = undefined;
        crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(
            self.secp256k1_scalar,
            &result_tag,
            self.secp256k1_scalar,
            &[_]u8{},
            self.nonce.*,
            self.pin_key.*,
        );

        @memcpy(self.tag, &result_tag);

        var email_result_tag: [16]u8 = undefined;
        crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(
            self.email,
            &email_result_tag,
            self.email,
            &[_]u8{},
            self.nonce.*,
            self.pin_key.*,
        );
        @memcpy(self.email_tag, &email_result_tag);

        self.encrypted = true;
        return result_tag;
    }

    pub fn unlock(self: *KeyStore) !void {
        if (!self.encrypted) return;

        crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(
            self.secp256k1_scalar,
            self.secp256k1_scalar,
            self.tag.*,
            &[_]u8{},
            self.nonce.*,
            self.pin_key.*,
        ) catch {
            return error.DecryptionFailed;
        };

        crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(
            self.email,
            self.email,
            self.email_tag.*,
            &[_]u8{},
            self.nonce.*,
            self.pin_key.*,
        ) catch {
            return error.DecryptionFailed;
        };

        self.encrypted = false;
    }

    pub fn deriveEd25519(self: *KeyStore) !void {
        if (self.encrypted) {
            return error.OperationOnEncryptedKey;
        }
        if (self.ed25519_derived) return;

        // Safe to use the secp256 scalar, generateDeterministic hashes and clamps.
        // Lack of domain separation is intentions, using npub "as" ssh key is the point.
        @memcpy(self.ed25519_seed, self.secp256k1_scalar);
        const keypair = try Ed25519.KeyPair.generateDeterministic(self.ed25519_seed.*);
        @memcpy(self.ed25519_secret, &keypair.secret_key.bytes);
        @memcpy(self.ed25519_public, &keypair.public_key.bytes);

        self.ed25519_derived = true;
    }

    pub fn zeroEd25519(self: *KeyStore) void {
        @memset(self.ed25519_seed, 0);
        @memset(self.ed25519_secret, 0);
        @memset(self.ed25519_public, 0);
        self.ed25519_derived = false;
    }

    pub fn deriveKey(pin: []const u8, salt: [32]u8, out: *[32]u8) !void {
        if (pin.len < 4) {
            return error.PinTooShort;
        }
        try crypto.pwhash.argon2.kdf(
            std.heap.page_allocator,
            out,
            pin,
            &salt,
            .{
                .t = 4,
                .m = 102400,
                .p = 8,
            },
            .argon2id,
        );
    }

    pub fn setPIN(self: *KeyStore, new_pin: []const u8) !void {
        // Must be unlocked to change PIN
        if (self.encrypted) {
            return error.OperationOnEncryptedKey;
        }

        // Generate new salt
        crypto.random.bytes(self.salt);

        // Derive new key
        try deriveKey(new_pin, self.salt.*, self.pin_key);

        self.dirty = true;
    }

    pub fn generateKey(self: *KeyStore) !void {
        const was_encrypted = self.encrypted;
        if (was_encrypted) {
            try self.unlock();
        }
        defer if (was_encrypted) {
            _ = self.lock() catch {};
        };

        crypto.random.bytes(self.secp256k1_scalar);

        self.dirty = true;
    }

    pub fn setEmail(self: *KeyStore, email: []const u8) !void {
        if (email.len > 256) {
            return error.EmailTooLong;
        }

        const was_encrypted = self.encrypted;
        if (was_encrypted) {
            try self.unlock();
        }
        defer if (was_encrypted) {
            _ = self.lock() catch {};
        };

        @memset(self.email, 0);
        @memcpy(self.email[0..email.len], email);

        self.dirty = true;
    }

    pub fn getEmail(self: *KeyStore, out: []u8) ![]u8 {
        const was_encrypted = self.encrypted;
        if (was_encrypted) {
            try self.unlock();
        }
        defer if (was_encrypted) {
            _ = self.lock() catch {};
        };
        var email_len: usize = 0;
        for (self.email) |byte| {
            if (byte == 0) break;
            email_len += 1;
        }
        if (email_len > out.len) {
            return error.BufferTooSmall;
        }
        if (email_len == 0) {
            return out[0..0];
        }
        @memcpy(out[0..email_len], self.email[0..email_len]);
        return out[0..email_len];
    }

    pub fn readSecureInput(self: *KeyStore, prompt: []const u8) ![]u8 {
        @memset(self.user_input, 0);
        const result = try self.secure_input.getInput(prompt, self.user_input);
        return result;
    }

    pub fn zeroSecureInput(self: *KeyStore) void {
        @memset(self.user_input, 0);
    }

    pub fn load(secure_input: *SecureInput, allocator: mem.Allocator, filename: []const u8) !*KeyStore {
        var temp_store = try KeyStore.init(secure_input, allocator);
        defer temp_store.deinit();

        const pin_buf = try temp_store.readSecureInput("Enter PIN: ");
        defer temp_store.zeroSecureInput();
        const pin = mem.sliceTo(pin_buf, '\n');

        return try loadWithPin(secure_input, allocator, filename, pin);
    }

    pub fn loadWithPin(
        secure_input: *SecureInput,
        allocator: mem.Allocator,
        filename: []const u8,
        pin: []const u8,
    ) !*KeyStore {
        var store_ptr = try allocator.create(KeyStore);
        errdefer allocator.destroy(store_ptr);

        store_ptr.* = try KeyStore.init(secure_input, allocator);
        errdefer store_ptr.deinit();

        store_ptr.filename = try KeyFile.normalizePath(allocator, filename);

        const pin_trimmed = mem.sliceTo(pin, '\n');

        // Try to load the file, initialize new keystore if it doesn't exist
        KeyFile.loadWithBackups(
            store_ptr,
            allocator,
            store_ptr.filename,
            pin_trimmed,
        ) catch |err| {
            if (err == error.FileNotFound) {
                // File doesn't exist, initialize new keystore
                crypto.random.bytes(store_ptr.salt);
                crypto.random.bytes(store_ptr.nonce);
                try deriveKey(pin_trimmed, store_ptr.salt.*, store_ptr.pin_key);
                return store_ptr;
            }
            return err;
        };
        try store_ptr.unlock();
        _ = try store_ptr.lock();
        return store_ptr;
    }

    pub fn save(self: *KeyStore) !void {
        if (!self.dirty) return;

        const was_encrypted = self.encrypted;
        if (!was_encrypted) {
            _ = try self.lock();
        }
        defer if (!was_encrypted) {
            self.unlock() catch {};
        };

        try KeyFile.save(self, self.allocator, self.filename);

        self.dirty = false;
    }

    pub fn deleteFiles(self: *KeyStore) void {
        if (self.filename.len == 0) return;
        KeyFile.deleteWithBackups(self.allocator, self.filename);
    }

    pub fn listKeys(allocator: mem.Allocator, dir_path: []const u8) ![][]const u8 {
        return KeyFile.listKeys(allocator, dir_path);
    }

    pub fn createNew(
        secure_input: *SecureInput,
        allocator: mem.Allocator,
        filename: []const u8,
    ) !*KeyStore {
        return KeyFile.createNewKey(secure_input, allocator, filename);
    }

    pub fn deleteKey(allocator: mem.Allocator, filename: []const u8) !void {
        return KeyFile.deleteKey(allocator, filename);
    }

    pub fn destroy(self: *KeyStore) void {
        self.deinit();
        self.allocator.destroy(self);
    }
};
