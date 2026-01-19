// agent/messages/control.zig - Key management control messages

const std = @import("std");
const mem = std.mem;
const fs = std.fs;

const KeyStore = @import("keystore").KeyStore;
const util = @import("agent_util");
const protocol = @import("agent_messages_protocol");

const KeyCache = util.KeyCache;

pub const BASED_AGENT_LOAD_KEY = util.BASED_AGENT_LOAD_KEY;
pub const BASED_AGENT_UNLOAD_KEY = util.BASED_AGENT_UNLOAD_KEY;
pub const BASED_AGENT_UNLOAD_ALL = util.BASED_AGENT_UNLOAD_ALL;
pub const BASED_AGENT_LIST_KEYS_REQUEST = util.BASED_AGENT_LIST_KEYS_REQUEST;
pub const BASED_AGENT_LIST_KEYS_RESPONSE = util.BASED_AGENT_LIST_KEYS_RESPONSE;

// ============================================================================
// LOAD_KEY Request (201)
// Wire: [0..4: length][4: type=201][5..9: name_len][9..: name]
// ============================================================================

pub const LoadKeyRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) LoadKeyRequest {
        const name_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .name_len = workspace[5..9],
            .name = if (name_len > 0 and workspace.len >= 9 + name_len)
                workspace[9 .. 9 + name_len]
            else
                &[_]u8{},
        };
    }

    pub fn setName(self: *LoadKeyRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_LOAD_KEY;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const LoadKeyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_LOAD_KEY) return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH) return error.NameInvalid;
    }

    pub fn asBytes(self: *const LoadKeyRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const LoadKeyRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.load(self.name);
        errdefer store.destroy();

        // If already in cache, destroy newly loaded one
        if (cache.contains(self.name)) {
            store.destroy();
        } else {
            try cache.put(self.name, store);
        }

        var success = protocol.SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};

// ============================================================================
// UNLOAD_KEY Request (202)
// Wire: [0..4: length][4: type=202][5..9: name_len][9..: name]
// ============================================================================

pub const UnloadKeyRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) UnloadKeyRequest {
        const name_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .name_len = workspace[5..9],
            .name = if (name_len > 0 and workspace.len >= 9 + name_len)
                workspace[9 .. 9 + name_len]
            else
                &[_]u8{},
        };
    }

    pub fn setName(self: *UnloadKeyRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_UNLOAD_KEY;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const UnloadKeyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_UNLOAD_KEY) return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH) return error.NameInvalid;
    }

    pub fn asBytes(self: *const UnloadKeyRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const UnloadKeyRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        if (cache.contains(self.name)) {
            cache.remove(self.name);
        }
        var success = protocol.SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};

// ============================================================================
// UNLOAD_ALL Request (203)
// Wire: [0..4: length=1][4: type=203]
// ============================================================================

pub const UnloadAllRequest = struct {
    length: []u8,
    msg_type: []u8,

    pub fn init(workspace: []u8) UnloadAllRequest {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
        };
    }

    pub fn set(self: *UnloadAllRequest) void {
        mem.writeInt(u32, self.length[0..4], 1, .big);
        self.msg_type[0] = BASED_AGENT_UNLOAD_ALL;
    }

    pub fn validate(self: *const UnloadAllRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_UNLOAD_ALL) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const UnloadAllRequest) []const u8 {
        return self.length.ptr[0..5];
    }

    pub fn handle(
        self: *const UnloadAllRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        _ = self;
        cache.clear();

        var success = protocol.SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};

// ============================================================================
// LIST_KEYS Request (204) / Response
// Wire: [0..4: length=1][4: type=204] (request)
// Response: [0..4: length][4: type=204][5..9: count][entries...]
// Entry: [4: name_len][name][1: loaded]
// ============================================================================

pub const ListKeysRequest = struct {
    length: []u8,
    msg_type: []u8,

    pub fn init(workspace: []u8) ListKeysRequest {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
        };
    }

    pub fn set(self: *ListKeysRequest) void {
        mem.writeInt(u32, self.length[0..4], 1, .big);
        self.msg_type[0] = BASED_AGENT_LIST_KEYS_REQUEST;
    }

    pub fn validate(self: *const ListKeysRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_LIST_KEYS_REQUEST) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const ListKeysRequest) []const u8 {
        return self.length.ptr[0..5];
    }

    pub fn handle(
        self: *const ListKeysRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        _ = self;
        var dir = try fs.cwd().openDir(cache.config.based_dir, .{ .iterate = true });
        defer dir.close();

        var response = ListKeysResponse.init(workspace);
        var iter = dir.iterate();
        while (try iter.next()) |entry| {
            if (entry.kind != .file) continue;
            if (!mem.endsWith(u8, entry.name, ".dat")) continue;

            const name = entry.name[0 .. entry.name.len - 4]; // Strip .dat
            const loaded = cache.contains(name);

            try response.addEntry(name, loaded, workspace);
        }

        return response.asBytes();
    }
};

pub const ListKeysResponse = struct {
    length: []u8,
    msg_type: []u8,
    count: []u8,
    entries_end: usize,

    pub fn init(workspace: []u8) ListKeysResponse {
        const is_existing = workspace.len >= 9 and workspace[4] == BASED_AGENT_LIST_KEYS_RESPONSE;

        var entries_end: usize = 9;

        if (!is_existing) {
            workspace[4] = BASED_AGENT_LIST_KEYS_RESPONSE;
            std.mem.writeInt(u32, workspace[5..9], 0, .big);
            std.mem.writeInt(u32, workspace[0..4], 5, .big);
        } else {
            // Calculate entries_end from existing data
            const count = std.mem.readInt(u32, workspace[5..9], .big);
            var pos: usize = 9;
            var i: usize = 0;
            while (i < count) : (i += 1) {
                const name_len = std.mem.readInt(u32, workspace[pos..][0..4], .big);
                pos += 4 + name_len + 1; // name_len + name + loaded flag
            }
            entries_end = pos;
        }

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .count = workspace[5..9],
            .entries_end = entries_end,
        };
    }

    pub fn addEntry(
        self: *ListKeysResponse,
        name: []const u8,
        loaded: bool,
        workspace: []u8,
    ) !void {
        if (name.len > util.MAX_NAME_LENGTH) return error.NameTooLong;

        const needed = 4 + name.len + 1;
        if (self.entries_end + needed > workspace.len) return error.BufferTooSmall;

        var pos = self.entries_end;

        mem.writeInt(u32, workspace[pos..][0..4], @intCast(name.len), .big);
        pos += 4;

        @memcpy(workspace[pos .. pos + name.len], name);
        pos += name.len;

        workspace[pos] = if (loaded) 1 else 0;
        pos += 1;

        self.entries_end = pos;

        const current_count = mem.readInt(u32, self.count[0..4], .big);
        mem.writeInt(u32, self.count[0..4], current_count + 1, .big);

        self.msg_type[0] = BASED_AGENT_LIST_KEYS_RESPONSE;
        const msg_len = 1 + 4 + (self.entries_end - 9);
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const ListKeysResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_LIST_KEYS_RESPONSE) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const ListKeysResponse) []const u8 {
        return self.length.ptr[0 .. 4 + 1 + 4 + (self.entries_end - 9)];
    }

    pub const KeyIterator = struct {
        data: []const u8,
        count: u32,
        pos: usize,
        index: usize,

        pub fn next(self: *KeyIterator) ?[]const u8 {
            if (self.index >= self.count) return null;

            // Add bounds check
            if (self.pos + 4 > self.data.len) return null;

            const name_len = mem.readInt(u32, self.data[self.pos..][0..4], .big);
            self.pos += 4;

            // Add bounds check for name
            if (self.pos + name_len > self.data.len) return null;

            const name = self.data[self.pos .. self.pos + name_len];
            self.pos += name_len;
            self.pos += 1; // skip loaded flag

            self.index += 1;
            return name;
        }
    };

    pub fn keyIterator(self: *const ListKeysResponse) KeyIterator {
        const count = mem.readInt(u32, self.count[0..4], .big);
        return .{
            .data = self.asBytes(),
            .count = count,
            .pos = 9,
            .index = 0,
        };
    }
};
