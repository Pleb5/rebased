// agent/messages/mgmt.zig - Key management mutation messages

const std = @import("std");
const mem = std.mem;
const fs = std.fs;

const KeyStore = @import("keystore").KeyStore;
const helpers = @import("helpers");

const util = @import("agent_util");
const protocol = @import("agent_messages_protocol");

const KeyCache = util.KeyCache;

pub const BASED_AGENT_GENERATE_KEY = util.BASED_AGENT_GENERATE_KEY;
pub const BASED_AGENT_SET_EMAIL = util.BASED_AGENT_SET_EMAIL;
pub const BASED_AGENT_ADD_KEY = util.BASED_AGENT_ADD_KEY;
pub const BASED_AGENT_DELETE_KEY = util.BASED_AGENT_DELETE_KEY;

// ============================================================================
// GENERATE_KEY Request (240)
// Wire: [0..4: length][4: type=240][5..9: name_len][9..: name]
// ============================================================================

pub const GenerateKeyRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) GenerateKeyRequest {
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

    pub fn setName(self: *GenerateKeyRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_GENERATE_KEY;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const GenerateKeyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_GENERATE_KEY) return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH) return error.NameInvalid;
    }

    pub fn asBytes(self: *const GenerateKeyRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const GenerateKeyRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const key_file = try cache.config.keyPath(self.name);
        defer cache.allocator.free(key_file);

        const store = try KeyStore.createNew(&cache.secure_input, cache.allocator, key_file);
        defer store.destroy();

        try store.generateKey();
        try store.save();
        // Second PIN entry
        _ = cache.get(self.name) catch {
            try KeyStore.deleteKey(cache.allocator, key_file);
            return error.PinIncorrect;
        };

        var success = protocol.SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};

// ============================================================================
// SET_EMAIL Request (241)
// Wire: [0..4: length][4: type=241][5..9: name_len][name][email_len][email]
// ============================================================================

pub const SetEmailRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,
    email_len: []u8,
    email: []u8,

    pub fn init(workspace: []u8) SetEmailRequest {
        if (workspace.len < 13) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .name_len = workspace[5..9],
                .name = &[_]u8{},
                .email_len = &[_]u8{},
                .email = &[_]u8{},
            };
        }

        const name_len = mem.readInt(u32, workspace[5..9], .big);
        if (workspace.len < 9 + name_len + 4) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .name_len = workspace[5..9],
                .name = &[_]u8{},
                .email_len = &[_]u8{},
                .email = &[_]u8{},
            };
        }

        const email_len_pos = 9 + name_len;
        const email_len = mem.readInt(u32, workspace[email_len_pos..][0..4], .big);

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .name_len = workspace[5..9],
            .name = workspace[9 .. 9 + name_len],
            .email_len = workspace[email_len_pos..][0..4],
            .email = if (workspace.len >= email_len_pos + 4 + email_len)
                workspace[email_len_pos + 4 .. email_len_pos + 4 + email_len]
            else
                &[_]u8{},
        };
    }

    pub fn setNameAndEmail(
        self: *SetEmailRequest,
        name: []const u8,
        email: []const u8,
        workspace: []u8,
    ) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (email.len == 0 or email.len > util.MAX_EMAIL_LENGTH) return error.EmailInvalid;
        if (9 + name.len + 4 + email.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_SET_EMAIL;

        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);
        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const email_len_pos = 9 + name.len;
        self.email_len = workspace[email_len_pos..][0..4];
        mem.writeInt(u32, self.email_len[0..4], @intCast(email.len), .big);

        const email_pos = email_len_pos + 4;
        @memcpy(workspace[email_pos .. email_pos + email.len], email);
        self.email = workspace[email_pos .. email_pos + email.len];

        const msg_len = 1 + 4 + name.len + 4 + email.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const SetEmailRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_SET_EMAIL) return error.WrongMessageType;
        if (self.name.len == 0 or self.name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (self.email.len == 0 or self.email.len > util.MAX_EMAIL_LENGTH) return error.EmailInvalid;
    }

    pub fn asBytes(self: *const SetEmailRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len + 4 + self.email.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const SetEmailRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.get(self.name);
        try store.setEmail(self.email);
        try store.save();

        var success = protocol.SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};

// ============================================================================
// ADD_KEY Request (242) - Import from nsec
// Wire: [0..4: length][4: type=242][5..9: name_len][9..: name]
// ============================================================================

pub const AddKeyRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) AddKeyRequest {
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

    pub fn setName(
        self: *AddKeyRequest,
        name: []const u8,
        workspace: []u8,
    ) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH)
            return error.NameInvalid;
        if (9 + name.len > workspace.len)
            return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_ADD_KEY;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const AddKeyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_ADD_KEY)
            return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH)
            return error.NameInvalid;
    }

    pub fn asBytes(self: *const AddKeyRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const AddKeyRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const key_file = try cache.config.keyPath(self.name);
        defer cache.allocator.free(key_file);

        const store = try helpers.createKeyFromNsec(&cache.secure_input, cache.allocator, key_file);
        defer store.destroy();

        try store.save();
        // Second PIN entry
        _ = cache.get(self.name) catch {
            try KeyStore.deleteKey(cache.allocator, key_file);
            return error.PinIncorrect;
        };

        var success = protocol.SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};

// ============================================================================
// DELETE_KEY Request (243)
// Wire: [0..4: length][4: type=243][5..9: name_len][9..: name]
// ============================================================================

pub const DeleteKeyRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) DeleteKeyRequest {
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

    pub fn setName(self: *DeleteKeyRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_DELETE_KEY;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const DeleteKeyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_DELETE_KEY) return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH) return error.NameInvalid;
    }

    pub fn asBytes(self: *const DeleteKeyRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const DeleteKeyRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        // Force pin entry
        const store = try cache.load(self.name);
        store.destroy();

        const key_file = try cache.config.keyPath(self.name);
        defer cache.allocator.free(key_file);
        cache.remove(self.name);
        try KeyStore.deleteKey(cache.allocator, key_file);

        var success = protocol.SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};
