// agent/util.zig - Low-level IPC, workspace, and shared state

const std = @import("std");
const net = std.net;
const mem = std.mem;

const Config = @import("config").Config;
const KeyStore = @import("keystore").KeyStore;
const SecureInput = @import("secure_input").SecureInput;

// ============================================================================
// Workspace - Heap-allocated send/recv buffers
// ============================================================================

pub const ProtocolWorkspace = struct {
    data: [4096]u8 align(4096),
    send: []u8,
    recv: []u8,

    pub fn init(allocator: mem.Allocator) !*ProtocolWorkspace {
        const ws = try allocator.create(ProtocolWorkspace);
        ws.send = ws.data[0..2048];
        ws.recv = ws.data[2048..4096];
        return ws;
    }

    pub fn deinit(self: *ProtocolWorkspace, allocator: mem.Allocator) void {
        @memset(&self.data, 0);
        allocator.destroy(self);
    }

    pub fn clear(self: *ProtocolWorkspace) void {
        @memset(&self.data, 0);
    }
};

const CacheEntry = struct {
    name: []const u8,
    store: *KeyStore,
    last_loaded: i64,
    last_used: i64,
};

pub const KeyCache = struct {
    entries: std.StringHashMap(*CacheEntry),
    allocator: mem.Allocator,
    config: *Config,
    secure_input: SecureInput,

    pub fn init(allocator: mem.Allocator, config: *Config) !KeyCache {
        return .{
            .entries = std.StringHashMap(*CacheEntry).init(allocator),
            .allocator = allocator,
            .config = config,
            .secure_input = try SecureInput.init(allocator),
        };
    }

    pub fn deinit(self: *KeyCache) void {
        var iter = self.entries.iterator();
        while (iter.next()) |entry| {
            entry.value_ptr.*.store.save() catch {};
            entry.value_ptr.*.store.destroy();
            self.allocator.free(entry.value_ptr.*.name);
            self.allocator.destroy(entry.value_ptr.*);
        }
        self.entries.deinit();
        self.secure_input.deinit();
    }

    pub fn load(self: *KeyCache, name: []const u8) !*KeyStore {
        const key_file = try self.config.keyPath(name);
        defer self.allocator.free(key_file);
        try std.fs.accessAbsolute(key_file, .{});
        const store = try KeyStore.load(&self.secure_input, self.allocator, key_file);
        errdefer store.destroy();
        return store;
    }

    pub fn contains(self: *KeyCache, name: []const u8) bool {
        return self.entries.contains(name);
    }

    // Read-through
    pub fn get(self: *KeyCache, name: []const u8) !*KeyStore {
        if (self.entries.get(name)) |cached| {
            cached.last_used = std.time.timestamp();
            return cached.store;
        }
        const store = try self.load(name);
        try self.put(name, store);
        return store;
    }

    pub fn put(self: *KeyCache, name: []const u8, store: *KeyStore) !void {
        const now = std.time.timestamp();

        // If already exists, update timestamps
        if (self.entries.get(name)) |existing| {
            existing.last_loaded = now;
            existing.last_used = now;
            return;
        }

        // Check if cache is full
        if (self.entries.count() >= self.config.agent_cache_size) {
            try self.evictOldest();
        }

        const cached = try self.allocator.create(CacheEntry);
        cached.* = .{
            .name = try self.allocator.dupe(u8, name),
            .store = store,
            .last_loaded = now,
            .last_used = now,
        };

        try self.entries.put(cached.name, cached);
    }

    pub fn remove(self: *KeyCache, name: []const u8) void {
        if (self.entries.get(name)) |cached| {
            _ = self.entries.remove(name);
            cached.store.save() catch {};
            cached.store.destroy();
            self.allocator.free(cached.name);
            self.allocator.destroy(cached);
        }
    }

    pub fn evictStale(self: *KeyCache) void {
        const now = std.time.timestamp();
        var to_remove = std.ArrayList([]const u8).init(self.allocator);
        defer to_remove.deinit();

        var iter = self.entries.iterator();
        while (iter.next()) |entry| {
            const cached = entry.value_ptr.*;
            const time_since_used = now - cached.last_used;
            const time_since_loaded = now - cached.last_loaded;

            if (time_since_used >= self.config.agent_disuse_timeout_secs or
                time_since_loaded >= self.config.agent_maximum_timeout_secs)
            {
                to_remove.append(entry.key_ptr.*) catch {};
            }
        }

        for (to_remove.items) |name| {
            self.remove(name);
        }
    }

    fn evictOldest(self: *KeyCache) !void {
        var oldest: ?*CacheEntry = null;
        var oldest_time: i64 = std.math.maxInt(i64);

        var iter = self.entries.iterator();
        while (iter.next()) |entry| {
            if (entry.value_ptr.*.last_used < oldest_time) {
                oldest_time = entry.value_ptr.*.last_used;
                oldest = entry.value_ptr.*;
            }
        }

        if (oldest) |old| {
            self.remove(old.name);
        }
    }

    pub fn clear(self: *KeyCache) void {
        var to_remove = std.ArrayList([]const u8).init(self.allocator);
        defer to_remove.deinit();

        var iter = self.entries.iterator();
        while (iter.next()) |entry| {
            to_remove.append(entry.key_ptr.*) catch {};
        }

        for (to_remove.items) |name| {
            self.remove(name);
        }
    }
};

// ============================================================================
// IPC Helpers
// ============================================================================

pub fn send(stream: net.Stream, msg_bytes: []const u8) !void {
    try stream.writeAll(msg_bytes);
}

pub fn recv(stream: net.Stream, workspace: []u8) ![]const u8 {
    var len_buf: [4]u8 = undefined;
    const len_bytes = try stream.readAll(&len_buf);
    if (len_bytes != 4) return error.IncompleteFrame;

    const msg_len = mem.readInt(u32, &len_buf, .big);
    if (msg_len > 2048) return error.MessageTooLarge;
    if (4 + msg_len > workspace.len) return error.BufferTooSmall;

    @memcpy(workspace[0..4], &len_buf);

    const body_bytes = try stream.readAll(workspace[4 .. 4 + msg_len]);
    if (body_bytes != msg_len) return error.IncompleteMessage;

    return workspace[0 .. 4 + msg_len];
}

pub fn connect(socket_path: []const u8) !net.Stream {
    return try net.connectUnixSocket(socket_path);
}

// ============================================================================
// Protocol Constants
// ============================================================================

pub const MAX_MESSAGE_SIZE: usize = 2048;
pub const MAX_NAME_LENGTH: usize = 255;
pub const MAX_EMAIL_LENGTH: usize = 256;
pub const MAX_TAG_LENGTH: usize = 1024;
pub const MAX_FILENAME_LENGTH: usize = 4096;
pub const MAX_SIGNATURE_LENGTH: usize = 8192;

// Message codes:

pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENT_ERROR: u8 = 7;
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENT_AUTH_REQUEST: u8 = 13;
pub const SSH_AGENT_AUTH_RESPONSE: u8 = 14;

pub const BASED_AGENT_TTY_UPDATE: u8 = 50;

pub const BASED_AGENT_LOAD_KEY: u8 = 51;
pub const BASED_AGENT_UNLOAD_KEY: u8 = 52;
pub const BASED_AGENT_UNLOAD_ALL: u8 = 53;
pub const BASED_AGENT_LIST_KEYS_REQUEST: u8 = 54;
pub const BASED_AGENT_LIST_KEYS_RESPONSE: u8 = 55;

pub const BASED_AGENT_NPUB_REQUEST: u8 = 70;
pub const BASED_AGENT_NPUB_RESPONSE: u8 = 71;
pub const BASED_AGENT_SSH_PUBKEY_REQUEST: u8 = 72;
pub const BASED_AGENT_SSH_PUBKEY_RESPONSE: u8 = 73;
pub const BASED_AGENT_EMAIL_REQUEST: u8 = 74;
pub const BASED_AGENT_EMAIL_RESPONSE: u8 = 75;
pub const BASED_AGENT_MINISIGN_PUBKEY_REQUEST: u8 = 76;
pub const BASED_AGENT_MINISIGN_PUBKEY_RESPONSE: u8 = 77;
pub const BASED_AGENT_NSEC_REQUEST: u8 = 78;
pub const BASED_AGENT_NSEC_RESPONSE: u8 = 79;

pub const BASED_AGENT_NOSTR_SIGN_REQUEST: u8 = 90;
pub const BASED_AGENT_NOSTR_SIGN_RESPONSE: u8 = 91;
pub const BASED_AGENT_SSH_SIGN_REQUEST: u8 = 92;
pub const BASED_AGENT_SSH_SIGN_RESPONSE: u8 = 93;
pub const BASED_AGENT_MINISIGN_SIGN_REQUEST: u8 = 94;
pub const BASED_AGENT_MINISIGN_SIGN_RESPONSE: u8 = 95;

pub const BASED_AGENT_GENERATE_KEY: u8 = 110;
pub const BASED_AGENT_SET_EMAIL: u8 = 111;
pub const BASED_AGENT_ADD_KEY: u8 = 112;
pub const BASED_AGENT_DELETE_KEY: u8 = 113;

pub const BASED_AGENT_BIP340_VERIFY_REQUEST: u8 = 130;
pub const BASED_AGENT_BIP340_VERIFY_RESPONSE: u8 = 131;
pub const BASED_AGENT_MINISIGN_VERIFY_REQUEST: u8 = 132;
pub const BASED_AGENT_MINISIGN_VERIFY_RESPONSE: u8 = 133;

// Errors:

pub const ErrorCode = enum(u32) {
    success = 0,
    unknown_error = 1,
    buffer_too_small = 2,
    truncated_message = 3,
    wrong_message_type = 4,
    invalid_field_length = 5,
    key_not_found = 6,
    key_already_loaded = 7,
    pin_incorrect = 8,
    decryption_failed = 9,
    file_not_found = 10,
    io_error = 11,
    signature_failed = 12,
    verification_failed = 13,
    name_too_long = 14,
    email_too_long = 15,
    workspace_full = 16,
    operation_not_permitted = 17,
    key_already_exists = 18,
    path_already_exists = 19,
    invalid_key_format = 20,
};
