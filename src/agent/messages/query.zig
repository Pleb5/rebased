// agent/messages/query.zig - Key query messages

const std = @import("std");
const mem = std.mem;

const ssh = @import("ssh");
const helpers = @import("helpers");
const minisign = @import("minisign");

const util = @import("agent_util");
const protocol = @import("agent_messages_protocol");

const KeyCache = util.KeyCache;

pub const BASED_AGENT_NPUB_REQUEST = util.BASED_AGENT_NPUB_REQUEST;
pub const BASED_AGENT_NPUB_RESPONSE = util.BASED_AGENT_NPUB_RESPONSE;
pub const BASED_AGENT_SSH_PUBKEY_REQUEST = util.BASED_AGENT_SSH_PUBKEY_REQUEST;
pub const BASED_AGENT_SSH_PUBKEY_RESPONSE = util.BASED_AGENT_SSH_PUBKEY_RESPONSE;
pub const BASED_AGENT_EMAIL_REQUEST = util.BASED_AGENT_EMAIL_REQUEST;
pub const BASED_AGENT_EMAIL_RESPONSE = util.BASED_AGENT_EMAIL_RESPONSE;
pub const BASED_AGENT_MINISIGN_PUBKEY_REQUEST = util.BASED_AGENT_MINISIGN_PUBKEY_REQUEST;
pub const BASED_AGENT_MINISIGN_PUBKEY_RESPONSE = util.BASED_AGENT_MINISIGN_PUBKEY_RESPONSE;
pub const BASED_AGENT_NSEC_REQUEST = util.BASED_AGENT_NSEC_REQUEST;
pub const BASED_AGENT_NSEC_RESPONSE = util.BASED_AGENT_NSEC_RESPONSE;

// ============================================================================
// NPUB_REQUEST / NPUB_RESPONSE
// ============================================================================

pub const NpubRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) NpubRequest {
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

    pub fn setName(self: *NpubRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_NPUB_REQUEST;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const NpubRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_NPUB_REQUEST) return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH) return error.NameInvalid;
    }

    pub fn asBytes(self: *const NpubRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const NpubRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.get(self.name);
        var scratch: [256]u8 = undefined;
        const npub = try helpers.getNpub(store, scratch[0..]);
        logToFile("NPUB:  {s}\n", .{npub});
        var response = NpubResponse.init(workspace);
        try response.setString(npub, workspace);
        return response.asBytes();
    }
};

fn logToFile(comptime fmt: []const u8, args: anytype) void {
    const file = std.fs.createFileAbsolute("/tmp/testlog", .{ .truncate = false }) catch return;
    defer file.close();
    file.seekFromEnd(0) catch return;
    const writer = file.writer();
    writer.print(fmt, args) catch return;
    writer.writeAll("\n") catch return;
}

pub const NpubResponse = struct {
    length: []u8,
    msg_type: []u8,
    str_len: []u8,
    string: []u8,

    pub fn init(workspace: []u8) NpubResponse {
        const str_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .str_len = workspace[5..9],
            .string = if (str_len > 0 and workspace.len >= 9 + str_len)
                workspace[9 .. 9 + str_len]
            else
                &[_]u8{},
        };
    }

    pub fn setString(self: *NpubResponse, string: []const u8, workspace: []u8) !void {
        if (string.len > util.MAX_SIGNATURE_LENGTH) return error.StringTooLong;
        if (9 + string.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_NPUB_RESPONSE;
        mem.writeInt(u32, self.str_len[0..4], @intCast(string.len), .big);

        @memcpy(workspace[9 .. 9 + string.len], string);
        self.string = workspace[9 .. 9 + string.len];

        const msg_len = 1 + 4 + string.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const NpubResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_NPUB_RESPONSE) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const NpubResponse) []const u8 {
        const total_len = 4 + 1 + 4 + self.string.len;
        return self.length.ptr[0..total_len];
    }
};

// ============================================================================
// SSH_PUBKEY_REQUEST / SSH_PUBKEY_RESPONSE
// ============================================================================

pub const SshPubkeyRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) SshPubkeyRequest {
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

    pub fn setName(self: *SshPubkeyRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_SSH_PUBKEY_REQUEST;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const SshPubkeyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_SSH_PUBKEY_REQUEST)
            return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH)
            return error.NameInvalid;
    }

    pub fn asBytes(self: *const SshPubkeyRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const SshPubkeyRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.get(self.name);
        var scratch: [256]u8 = undefined;
        const pubkey = try ssh.getPublicKey(store, scratch[0..]);

        var response = SshPubkeyResponse.init(workspace);
        try response.setString(pubkey, workspace);
        return response.asBytes();
    }
};

pub const SshPubkeyResponse = struct {
    length: []u8,
    msg_type: []u8,
    str_len: []u8,
    string: []u8,

    pub fn init(workspace: []u8) SshPubkeyResponse {
        const str_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .str_len = workspace[5..9],
            .string = if (str_len > 0 and workspace.len >= 9 + str_len)
                workspace[9 .. 9 + str_len]
            else
                &[_]u8{},
        };
    }

    pub fn setString(self: *SshPubkeyResponse, string: []const u8, workspace: []u8) !void {
        if (string.len > util.MAX_SIGNATURE_LENGTH) return error.StringTooLong;
        if (9 + string.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_SSH_PUBKEY_RESPONSE;
        mem.writeInt(u32, self.str_len[0..4], @intCast(string.len), .big);

        @memcpy(workspace[9 .. 9 + string.len], string);
        self.string = workspace[9 .. 9 + string.len];

        const msg_len = 1 + 4 + string.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const SshPubkeyResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_SSH_PUBKEY_RESPONSE) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const SshPubkeyResponse) []const u8 {
        const total_len = 4 + 1 + 4 + self.string.len;
        return self.length.ptr[0..total_len];
    }
};

// ============================================================================
// EMAIL_REQUEST / EMAIL_RESPONSE
// ============================================================================

pub const EmailRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) EmailRequest {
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

    pub fn setName(self: *EmailRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_EMAIL_REQUEST;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const EmailRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_EMAIL_REQUEST) return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH) return error.NameInvalid;
    }

    pub fn asBytes(self: *const EmailRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const EmailRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.get(self.name);
        var scratch: [256]u8 = undefined;
        const email = try store.getEmail(scratch[0..]);

        var response = EmailResponse.init(workspace);
        try response.setString(email, workspace);
        return response.asBytes();
    }
};

pub const EmailResponse = struct {
    length: []u8,
    msg_type: []u8,
    str_len: []u8,
    string: []u8,

    pub fn init(workspace: []u8) EmailResponse {
        const str_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .str_len = workspace[5..9],
            .string = if (str_len > 0 and workspace.len >= 9 + str_len)
                workspace[9 .. 9 + str_len]
            else
                &[_]u8{},
        };
    }

    pub fn setString(self: *EmailResponse, string: []const u8, workspace: []u8) !void {
        if (string.len > util.MAX_SIGNATURE_LENGTH) return error.StringTooLong;
        if (9 + string.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_EMAIL_RESPONSE;
        mem.writeInt(u32, self.str_len[0..4], @intCast(string.len), .big);

        @memcpy(workspace[9 .. 9 + string.len], string);
        self.string = workspace[9 .. 9 + string.len];

        const msg_len = 1 + 4 + string.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const EmailResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_EMAIL_RESPONSE) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const EmailResponse) []const u8 {
        const total_len = 4 + 1 + 4 + self.string.len;
        return self.length.ptr[0..total_len];
    }
};

// ============================================================================
// MINISIGN_PUBKEY_REQUEST / MINISIGN_PUBKEY_RESPONSE
// ============================================================================

pub const MinisignPubkeyRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) MinisignPubkeyRequest {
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

    pub fn setName(self: *MinisignPubkeyRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH)
            return error.NameInvalid;
        if (9 + name.len > workspace.len)
            return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_MINISIGN_PUBKEY_REQUEST;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const MinisignPubkeyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_MINISIGN_PUBKEY_REQUEST)
            return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH)
            return error.NameInvalid;
    }

    pub fn asBytes(self: *const MinisignPubkeyRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const MinisignPubkeyRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.get(self.name);
        const pubkey = try minisign.getPublicKey(store, cache.allocator);
        defer cache.allocator.free(pubkey);

        var response = MinisignPubkeyResponse.init(workspace);
        try response.setString(pubkey, workspace);
        return response.asBytes();
    }
};

pub const MinisignPubkeyResponse = struct {
    length: []u8,
    msg_type: []u8,
    str_len: []u8,
    string: []u8,

    pub fn init(workspace: []u8) MinisignPubkeyResponse {
        const str_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .str_len = workspace[5..9],
            .string = if (str_len > 0 and workspace.len >= 9 + str_len)
                workspace[9 .. 9 + str_len]
            else
                &[_]u8{},
        };
    }

    pub fn setString(self: *MinisignPubkeyResponse, string: []const u8, workspace: []u8) !void {
        if (string.len > util.MAX_SIGNATURE_LENGTH) return error.StringTooLong;
        if (9 + string.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_MINISIGN_PUBKEY_RESPONSE;
        mem.writeInt(u32, self.str_len[0..4], @intCast(string.len), .big);

        @memcpy(workspace[9 .. 9 + string.len], string);
        self.string = workspace[9 .. 9 + string.len];

        const msg_len = 1 + 4 + string.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const MinisignPubkeyResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_MINISIGN_PUBKEY_RESPONSE) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const MinisignPubkeyResponse) []const u8 {
        const total_len = 4 + 1 + 4 + self.string.len;
        return self.length.ptr[0..total_len];
    }
};

// ============================================================================
// NSEC_REQUEST - Outputs to TTY, returns SUCCESS (no response message)
// ============================================================================

pub const NsecRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,

    pub fn init(workspace: []u8) NsecRequest {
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

    pub fn setName(self: *NsecRequest, name: []const u8, workspace: []u8) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_NSEC_REQUEST;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const msg_len = 1 + 4 + name.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const NsecRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_NSEC_REQUEST) return error.WrongMessageType;
        const name_len = mem.readInt(u32, self.name_len[0..4], .big);
        if (name_len == 0 or name_len > util.MAX_NAME_LENGTH) return error.NameInvalid;
    }

    pub fn asBytes(self: *const NsecRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const NsecRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        // Force pin entry
        const store = try cache.load(self.name);
        store.destroy();

        const store2 = try cache.get(self.name);
        try helpers.getNsec(store2, &cache.secure_input);

        var success = protocol.SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};
