// agent/messages/sign.zig - Signing operation messages

const std = @import("std");
const mem = std.mem;

const bip340 = @import("bip340");
const ssh = @import("ssh");
const minisign = @import("minisign");

const util = @import("agent_util");
const protocol = @import("agent_messages_protocol");

const KeyCache = util.KeyCache;

pub const BASED_AGENT_NOSTR_SIGN_REQUEST = util.BASED_AGENT_NOSTR_SIGN_REQUEST;
pub const BASED_AGENT_NOSTR_SIGN_RESPONSE = util.BASED_AGENT_NOSTR_SIGN_RESPONSE;
pub const BASED_AGENT_SSH_SIGN_REQUEST = util.BASED_AGENT_SSH_SIGN_REQUEST;
pub const BASED_AGENT_SSH_SIGN_RESPONSE = util.BASED_AGENT_SSH_SIGN_RESPONSE;
pub const BASED_AGENT_MINISIGN_SIGN_REQUEST = util.BASED_AGENT_MINISIGN_SIGN_REQUEST;
pub const BASED_AGENT_MINISIGN_SIGN_RESPONSE = util.BASED_AGENT_MINISIGN_SIGN_RESPONSE;

// ============================================================================
// NOSTR_SIGN Request (230)
// Wire: [0..4: length][4: type=230][5..9: name_len][name][32: hash]
// ============================================================================

pub const NostrSignRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,
    hash: []u8,

    pub fn init(workspace: []u8) NostrSignRequest {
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
            .hash = if (workspace.len >= 9 + name_len + 32)
                workspace[9 + name_len .. 9 + name_len + 32]
            else
                &[_]u8{},
        };
    }

    pub fn setNameAndHash(
        self: *NostrSignRequest,
        name: []const u8,
        hash: *const [32]u8,
        workspace: []u8,
    ) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (9 + name.len + 32 > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_NOSTR_SIGN_REQUEST;
        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);

        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        @memcpy(workspace[9 + name.len .. 9 + name.len + 32], hash);
        self.hash = workspace[9 + name.len .. 9 + name.len + 32];

        const msg_len = 1 + 4 + name.len + 32;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const NostrSignRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_NOSTR_SIGN_REQUEST) return error.WrongMessageType;
        if (self.hash.len != 32) return error.InvalidHash;
    }

    pub fn asBytes(self: *const NostrSignRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.name.len + 32;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const NostrSignRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.get(self.name);

        const hash: *const [32]u8 = @ptrCast(self.hash[0..32]);
        const signature = bip340.sign(store, hash, cache.allocator) catch
            return error.SignatureFailed;
        defer cache.allocator.free(signature);

        var response = NostrSignResponse.init(workspace);
        const sig: *const [64]u8 = @ptrCast(signature[0..64]);
        try response.setSignature(sig);
        return response.asBytes();
    }
};

pub const NostrSignResponse = struct {
    length: []u8,
    msg_type: []u8,
    signature: []u8,

    pub fn init(workspace: []u8) NostrSignResponse {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .signature = workspace[5..69],
        };
    }

    pub fn setSignature(self: *NostrSignResponse, signature: *const [64]u8) !void {
        self.msg_type[0] = BASED_AGENT_NOSTR_SIGN_RESPONSE;
        @memcpy(self.signature, signature);
        mem.writeInt(u32, self.length[0..4], 65, .big); // type + 64 bytes
    }

    pub fn validate(self: *const NostrSignResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_NOSTR_SIGN_RESPONSE)
            return error.WrongMessageType;
    }

    pub fn asBytes(self: *const NostrSignResponse) []const u8 {
        return self.length.ptr[0..69];
    }
};

// ============================================================================
// SSH_SIGN_REQUEST (231)
// Wire: [0..4: length][4: type=231][5..9: name_len][name][payload_len][payload][namespace_len][namespace]
// ============================================================================

pub const SshSignRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,
    payload_len: []u8,
    payload: []u8,
    namespace_len: []u8,
    namespace: []u8,

    pub fn init(workspace: []u8) SshSignRequest {
        if (workspace.len < 13) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .name_len = workspace[5..9],
                .name = &[_]u8{},
                .payload_len = &[_]u8{},
                .payload = &[_]u8{},
                .namespace_len = &[_]u8{},
                .namespace = &[_]u8{},
            };
        }

        const name_len = mem.readInt(u32, workspace[5..9], .big);
        if (workspace.len < 9 + name_len + 4) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .name_len = workspace[5..9],
                .name = &[_]u8{},
                .payload_len = &[_]u8{},
                .payload = &[_]u8{},
                .namespace_len = &[_]u8{},
                .namespace = &[_]u8{},
            };
        }

        const payload_len_pos = 9 + name_len;
        const payload_len = mem.readInt(u32, workspace[payload_len_pos..][0..4], .big);

        const namespace_len_pos = payload_len_pos + 4 + payload_len;
        if (workspace.len < namespace_len_pos + 4) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .name_len = workspace[5..9],
                .name = workspace[9 .. 9 + name_len],
                .payload_len = workspace[payload_len_pos..][0..4],
                .payload = &[_]u8{},
                .namespace_len = &[_]u8{},
                .namespace = &[_]u8{},
            };
        }

        const namespace_len = mem.readInt(u32, workspace[namespace_len_pos..][0..4], .big);

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .name_len = workspace[5..9],
            .name = workspace[9 .. 9 + name_len],
            .payload_len = workspace[payload_len_pos..][0..4],
            .payload = workspace[payload_len_pos + 4 .. payload_len_pos + 4 + payload_len],
            .namespace_len = workspace[namespace_len_pos..][0..4],
            .namespace = if (workspace.len >= namespace_len_pos + 4 + namespace_len)
                workspace[namespace_len_pos + 4 .. namespace_len_pos + 4 + namespace_len]
            else
                &[_]u8{},
        };
    }

    pub fn setFields(
        self: *SshSignRequest,
        name: []const u8,
        payload: []const u8,
        namespace: []const u8,
        workspace: []u8,
    ) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (payload.len > util.MAX_SIGNATURE_LENGTH) return error.PayloadTooLarge;
        if (namespace.len > util.MAX_NAME_LENGTH) return error.NamespaceTooLong;

        const needed = 9 + name.len + 4 + payload.len + 4 + namespace.len;
        if (needed > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_SSH_SIGN_REQUEST;

        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);
        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const payload_len_pos = 9 + name.len;
        self.payload_len = workspace[payload_len_pos..][0..4];
        mem.writeInt(u32, self.payload_len[0..4], @intCast(payload.len), .big);
        @memcpy(workspace[payload_len_pos + 4 .. payload_len_pos + 4 + payload.len], payload);
        self.payload = workspace[payload_len_pos + 4 .. payload_len_pos + 4 + payload.len];

        const namespace_len_pos = payload_len_pos + 4 + payload.len;
        self.namespace_len = workspace[namespace_len_pos..][0..4];
        mem.writeInt(u32, self.namespace_len[0..4], @intCast(namespace.len), .big);
        @memcpy(
            workspace[namespace_len_pos + 4 .. namespace_len_pos + 4 + namespace.len],
            namespace,
        );
        self.namespace = workspace[namespace_len_pos + 4 .. namespace_len_pos + 4 + namespace.len];

        const msg_len = 1 + 4 + name.len + 4 + payload.len + 4 + namespace.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const SshSignRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_SSH_SIGN_REQUEST) return error.WrongMessageType;
        if (self.name.len == 0) return error.InvalidMessage;
    }

    pub fn asBytes(self: *const SshSignRequest) []const u8 {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        return self.length.ptr[0 .. 4 + msg_len];
    }

    pub fn handle(
        self: *const SshSignRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.get(self.name);

        const signature = ssh.sign(
            store,
            self.payload,
            self.namespace,
            cache.allocator,
        ) catch
            return error.SignatureFailed;
        defer cache.allocator.free(signature);

        var response = SshSignResponse.init(workspace);
        try response.setSignature(signature, workspace);
        return response.asBytes();
    }
};

pub const SshSignResponse = struct {
    length: []u8,
    msg_type: []u8,
    sig_len: []u8,
    signature: []u8,

    pub fn init(workspace: []u8) SshSignResponse {
        const sig_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .sig_len = workspace[5..9],
            .signature = if (sig_len > 0 and workspace.len >= 9 + sig_len)
                workspace[9 .. 9 + sig_len]
            else
                &[_]u8{},
        };
    }

    pub fn setSignature(
        self: *SshSignResponse,
        signature: []const u8,
        workspace: []u8,
    ) !void {
        if (signature.len > util.MAX_SIGNATURE_LENGTH)
            return error.SignatureTooLarge;
        if (9 + signature.len > workspace.len)
            return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_SSH_SIGN_RESPONSE;
        mem.writeInt(u32, self.sig_len[0..4], @intCast(signature.len), .big);

        @memcpy(workspace[9 .. 9 + signature.len], signature);
        self.signature = workspace[9 .. 9 + signature.len];

        const msg_len = 1 + 4 + signature.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const SshSignResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_SSH_SIGN_RESPONSE)
            return error.WrongMessageType;
    }

    pub fn asBytes(self: *const SshSignResponse) []const u8 {
        const total_len = 4 + 1 + 4 + self.signature.len;
        return self.length.ptr[0..total_len];
    }
};

// ============================================================================
// MINISIGN_SIGN (232)
// Wire: [0..4: length][4: type=232][5..9: name_len][name][64: blake2b][32: sha256][filename_len][filename][tag_len][tag]
// ============================================================================

pub const MinisignSignRequest = struct {
    length: []u8,
    msg_type: []u8,
    name_len: []u8,
    name: []u8,
    blake2b_hash: []u8,
    sha256_hash: []u8,
    filename_len: []u8,
    filename: []u8,
    tag_len: []u8,
    tag: []u8,

    pub fn init(workspace: []u8) MinisignSignRequest {
        if (workspace.len < 13) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .name_len = workspace[5..9],
                .name = &[_]u8{},
                .blake2b_hash = &[_]u8{},
                .sha256_hash = &[_]u8{},
                .filename_len = &[_]u8{},
                .filename = &[_]u8{},
                .tag_len = &[_]u8{},
                .tag = &[_]u8{},
            };
        }

        const name_len = mem.readInt(u32, workspace[5..9], .big);
        if (workspace.len < 9 + name_len + 64 + 32 + 4) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .name_len = workspace[5..9],
                .name = &[_]u8{},
                .blake2b_hash = &[_]u8{},
                .sha256_hash = &[_]u8{},
                .filename_len = &[_]u8{},
                .filename = &[_]u8{},
                .tag_len = &[_]u8{},
                .tag = &[_]u8{},
            };
        }

        const blake2b_pos = 9 + name_len;
        const sha256_pos = blake2b_pos + 64;
        const filename_len_pos = sha256_pos + 32;
        const filename_len = mem.readInt(u32, workspace[filename_len_pos..][0..4], .big);

        const tag_len_pos = filename_len_pos + 4 + filename_len;
        if (workspace.len < tag_len_pos + 4) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .name_len = workspace[5..9],
                .name = workspace[9 .. 9 + name_len],
                .blake2b_hash = workspace[blake2b_pos .. blake2b_pos + 64],
                .sha256_hash = workspace[sha256_pos .. sha256_pos + 32],
                .filename_len = workspace[filename_len_pos..][0..4],
                .filename = workspace[filename_len_pos + 4 .. filename_len_pos + 4 + filename_len],
                .tag_len = &[_]u8{},
                .tag = &[_]u8{},
            };
        }

        const tag_len = mem.readInt(u32, workspace[tag_len_pos..][0..4], .big);

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .name_len = workspace[5..9],
            .name = workspace[9 .. 9 + name_len],
            .blake2b_hash = workspace[blake2b_pos .. blake2b_pos + 64],
            .sha256_hash = workspace[sha256_pos .. sha256_pos + 32],
            .filename_len = workspace[filename_len_pos..][0..4],
            .filename = workspace[filename_len_pos + 4 .. filename_len_pos + 4 + filename_len],
            .tag_len = workspace[tag_len_pos..][0..4],
            .tag = if (workspace.len >= tag_len_pos + 4 + tag_len)
                workspace[tag_len_pos + 4 .. tag_len_pos + 4 + tag_len]
            else
                &[_]u8{},
        };
    }

    pub fn setFields(
        self: *MinisignSignRequest,
        name: []const u8,
        blake2b: *const [64]u8,
        sha256: *const [32]u8,
        filename: []const u8,
        tag: []const u8,
        workspace: []u8,
    ) !void {
        if (name.len == 0 or name.len > util.MAX_NAME_LENGTH) return error.NameInvalid;
        if (filename.len > util.MAX_FILENAME_LENGTH) return error.FilenameTooLong;
        if (tag.len > util.MAX_TAG_LENGTH) return error.TagTooLong;

        const needed = 9 + name.len + 64 + 32 + 4 + filename.len + 4 + tag.len;
        if (needed > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_MINISIGN_SIGN_REQUEST;

        mem.writeInt(u32, self.name_len[0..4], @intCast(name.len), .big);
        @memcpy(workspace[9 .. 9 + name.len], name);
        self.name = workspace[9 .. 9 + name.len];

        const blake2b_pos = 9 + name.len;
        @memcpy(workspace[blake2b_pos .. blake2b_pos + 64], blake2b);
        self.blake2b_hash = workspace[blake2b_pos .. blake2b_pos + 64];

        const sha256_pos = blake2b_pos + 64;
        @memcpy(workspace[sha256_pos .. sha256_pos + 32], sha256);
        self.sha256_hash = workspace[sha256_pos .. sha256_pos + 32];

        const filename_len_pos = sha256_pos + 32;
        self.filename_len = workspace[filename_len_pos..][0..4];
        mem.writeInt(u32, self.filename_len[0..4], @intCast(filename.len), .big);
        @memcpy(workspace[filename_len_pos + 4 .. filename_len_pos + 4 + filename.len], filename);
        self.filename = workspace[filename_len_pos + 4 .. filename_len_pos + 4 + filename.len];

        const tag_len_pos = filename_len_pos + 4 + filename.len;
        self.tag_len = workspace[tag_len_pos..][0..4];
        mem.writeInt(u32, self.tag_len[0..4], @intCast(tag.len), .big);
        @memcpy(workspace[tag_len_pos + 4 .. tag_len_pos + 4 + tag.len], tag);
        self.tag = workspace[tag_len_pos + 4 .. tag_len_pos + 4 + tag.len];

        const msg_len = 1 + 4 + name.len + 64 + 32 + 4 + filename.len + 4 + tag.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const MinisignSignRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_MINISIGN_SIGN_REQUEST)
            return error.WrongMessageType;
        if (self.blake2b_hash.len != 64 or self.sha256_hash.len != 32)
            return error.InvalidHash;
    }

    pub fn asBytes(self: *const MinisignSignRequest) []const u8 {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        return self.length.ptr[0 .. 4 + msg_len];
    }

    pub fn handle(
        self: *const MinisignSignRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const store = try cache.get(self.name);

        const blake2b: *const [64]u8 = @ptrCast(self.blake2b_hash[0..64]);
        const sha256: *const [32]u8 = @ptrCast(self.sha256_hash[0..32]);

        const signature = minisign.sign(
            store,
            blake2b,
            sha256,
            self.filename,
            self.tag,
            cache.allocator,
        ) catch return error.SignatureFailed;
        defer cache.allocator.free(signature);

        var response = MinisignSignResponse.init(workspace);
        try response.setSignature(signature, workspace);
        return response.asBytes();
    }
};

pub const MinisignSignResponse = struct {
    length: []u8,
    msg_type: []u8,
    sig_len: []u8,
    signature: []u8,

    pub fn init(workspace: []u8) MinisignSignResponse {
        const sig_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .sig_len = workspace[5..9],
            .signature = if (sig_len > 0 and workspace.len >= 9 + sig_len)
                workspace[9 .. 9 + sig_len]
            else
                &[_]u8{},
        };
    }

    pub fn setSignature(
        self: *MinisignSignResponse,
        signature: []const u8,
        workspace: []u8,
    ) !void {
        if (signature.len > util.MAX_SIGNATURE_LENGTH) return error.SignatureTooLarge;
        if (9 + signature.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_MINISIGN_SIGN_RESPONSE;
        mem.writeInt(u32, self.sig_len[0..4], @intCast(signature.len), .big);

        @memcpy(workspace[9 .. 9 + signature.len], signature);
        self.signature = workspace[9 .. 9 + signature.len];

        const msg_len = 1 + 4 + signature.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const MinisignSignResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_MINISIGN_SIGN_RESPONSE)
            return error.WrongMessageType;
    }

    pub fn asBytes(self: *const MinisignSignResponse) []const u8 {
        const total_len = 4 + 1 + 4 + self.signature.len;
        return self.length.ptr[0..total_len];
    }
};
