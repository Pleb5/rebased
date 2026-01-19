// agent/messages/verify.zig - Signature verification messages

const std = @import("std");
const mem = std.mem;

const bip340 = @import("bip340");
const minisign = @import("minisign");

const util = @import("agent_util");
const protocol = @import("agent_messages_protocol");

const KeyCache = util.KeyCache;

pub const BASED_AGENT_BIP340_VERIFY_REQUEST = util.BASED_AGENT_BIP340_VERIFY_REQUEST;
pub const BASED_AGENT_BIP340_VERIFY_RESPONSE = util.BASED_AGENT_BIP340_VERIFY_RESPONSE;
pub const BASED_AGENT_MINISIGN_VERIFY_REQUEST = util.BASED_AGENT_MINISIGN_VERIFY_REQUEST;
pub const BASED_AGENT_MINISIGN_VERIFY_RESPONSE = util.BASED_AGENT_MINISIGN_VERIFY_RESPONSE;

// ============================================================================
// BIP340_VERIFY Request (250) - Stateless verification
// Wire: [0..4: length][4: type=250][32: pubkey][32: msg_hash][64: signature]
// ============================================================================

pub const Bip340VerifyRequest = struct {
    length: []u8,
    msg_type: []u8,
    pubkey: []u8,
    msg_hash: []u8,
    signature: []u8,

    pub fn init(workspace: []u8) Bip340VerifyRequest {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .pubkey = if (workspace.len >= 5 + 32) workspace[5..37] else &[_]u8{},
            .msg_hash = if (workspace.len >= 37 + 32) workspace[37..69] else &[_]u8{},
            .signature = if (workspace.len >= 69 + 64) workspace[69..133] else &[_]u8{},
        };
    }

    pub fn setFields(
        self: *Bip340VerifyRequest,
        pubkey: *const [32]u8,
        msg_hash: *const [32]u8,
        signature: *const [64]u8,
        workspace: []u8,
    ) !void {
        if (workspace.len < 133) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_BIP340_VERIFY_REQUEST;

        @memcpy(workspace[5..37], pubkey);
        self.pubkey = workspace[5..37];

        @memcpy(workspace[37..69], msg_hash);
        self.msg_hash = workspace[37..69];

        @memcpy(workspace[69..133], signature);
        self.signature = workspace[69..133];

        mem.writeInt(u32, self.length[0..4], 129, .big); // type + 32 + 32 + 64
    }

    pub fn validate(self: *const Bip340VerifyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_BIP340_VERIFY_REQUEST)
            return error.WrongMessageType;
        if (self.pubkey.len != 32 or self.msg_hash.len != 32 or self.signature.len != 64) {
            return error.InvalidMessage;
        }
    }

    pub fn asBytes(self: *const Bip340VerifyRequest) []const u8 {
        return self.length.ptr[0..133];
    }

    pub fn handle(
        self: *const Bip340VerifyRequest,
        _: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const pubkey: *const [32]u8 = @ptrCast(self.pubkey[0..32]);
        const msg_hash: *const [32]u8 = @ptrCast(self.msg_hash[0..32]);
        const signature: *const [64]u8 = @ptrCast(self.signature[0..64]);

        const valid = bip340.verify(pubkey, msg_hash, signature);

        var response = Bip340VerifyResponse.init(workspace);
        response.setValid(valid);
        return response.asBytes();
    }
};

pub const Bip340VerifyResponse = struct {
    length: []u8,
    msg_type: []u8,
    valid: []u8,

    pub fn init(workspace: []u8) Bip340VerifyResponse {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .valid = workspace[5..6],
        };
    }

    pub fn setValid(self: *Bip340VerifyResponse, valid: bool) void {
        self.msg_type[0] = BASED_AGENT_BIP340_VERIFY_RESPONSE;
        self.valid[0] = if (valid) 1 else 0;
        mem.writeInt(u32, self.length[0..4], 2, .big); // type + valid
    }

    pub fn validate(self: *const Bip340VerifyResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_BIP340_VERIFY_RESPONSE)
            return error.WrongMessageType;
    }

    pub fn asBytes(self: *const Bip340VerifyResponse) []const u8 {
        return self.length.ptr[0..6];
    }
};

// ============================================================================
// MINISIGN_VERIFY Request (251)
// Wire: [0..4: length][4: type=251][32: pubkey][64: blake2b][32: sha256][sig_len][signature]
// ============================================================================

pub const MinisignVerifyRequest = struct {
    length: []u8,
    msg_type: []u8,
    pubkey: []u8,
    blake2b_hash: []u8,
    sha256_hash: []u8,
    sig_len: []u8,
    signature: []u8,

    pub fn init(workspace: []u8) MinisignVerifyRequest {
        if (workspace.len < 137) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .pubkey = &[_]u8{},
                .blake2b_hash = &[_]u8{},
                .sha256_hash = &[_]u8{},
                .sig_len = &[_]u8{},
                .signature = &[_]u8{},
            };
        }

        const sig_len = mem.readInt(u32, workspace[133..137], .big);

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .pubkey = workspace[5..37],
            .blake2b_hash = workspace[37..101],
            .sha256_hash = workspace[101..133],
            .sig_len = workspace[133..137],
            .signature = if (workspace.len >= 137 + sig_len)
                workspace[137 .. 137 + sig_len]
            else
                &[_]u8{},
        };
    }

    pub fn setFields(
        self: *MinisignVerifyRequest,
        pubkey: *const [32]u8,
        blake2b: *const [64]u8,
        sha256: *const [32]u8,
        signature: []const u8,
        workspace: []u8,
    ) !void {
        if (signature.len > util.MAX_SIGNATURE_LENGTH) return error.SignatureTooLarge;
        const needed = 137 + signature.len;
        if (workspace.len < needed) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_MINISIGN_VERIFY_REQUEST;

        @memcpy(workspace[5..37], pubkey);
        self.pubkey = workspace[5..37];

        @memcpy(workspace[37..101], blake2b);
        self.blake2b_hash = workspace[37..101];

        @memcpy(workspace[101..133], sha256);
        self.sha256_hash = workspace[101..133];

        mem.writeInt(u32, workspace[133..137], @intCast(signature.len), .big);
        self.sig_len = workspace[133..137];

        @memcpy(workspace[137 .. 137 + signature.len], signature);
        self.signature = workspace[137 .. 137 + signature.len];

        const msg_len = 1 + 32 + 64 + 32 + 4 + signature.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const MinisignVerifyRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_MINISIGN_VERIFY_REQUEST)
            return error.WrongMessageType;
        if (self.pubkey.len != 32 or self.blake2b_hash.len != 64 or self.sha256_hash.len != 32) {
            return error.InvalidMessage;
        }
    }

    pub fn asBytes(self: *const MinisignVerifyRequest) []const u8 {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        return self.length.ptr[0 .. 4 + msg_len];
    }

    pub fn handle(
        self: *const MinisignVerifyRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        const pubkey: *const [32]u8 = @ptrCast(self.pubkey[0..32]);
        const blake2b: *const [64]u8 = @ptrCast(self.blake2b_hash[0..64]);
        const sha256: *const [32]u8 = @ptrCast(self.sha256_hash[0..32]);

        const trusted_comment = minisign.verify(
            pubkey,
            blake2b,
            sha256,
            self.signature,
            cache.allocator,
        ) catch {
            var response = MinisignVerifyResponse.init(workspace);
            try response.setResult(false, "Verification failed", workspace);
            return response.asBytes();
        };
        defer cache.allocator.free(trusted_comment);

        var response = MinisignVerifyResponse.init(workspace);
        try response.setResult(true, trusted_comment, workspace);
        return response.asBytes();
    }
};

pub const MinisignVerifyResponse = struct {
    length: []u8,
    msg_type: []u8,
    valid: []u8,
    comment_len: []u8,
    comment: []u8,

    pub fn init(workspace: []u8) MinisignVerifyResponse {
        const comment_len = if (workspace.len >= 10)
            mem.readInt(u32, workspace[6..10], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .valid = workspace[5..6],
            .comment_len = workspace[6..10],
            .comment = if (comment_len > 0 and workspace.len >= 10 + comment_len)
                workspace[10 .. 10 + comment_len]
            else
                &[_]u8{},
        };
    }

    pub fn setResult(
        self: *MinisignVerifyResponse,
        valid: bool,
        comment: []const u8,
        workspace: []u8,
    ) !void {
        if (comment.len > 4096) return error.CommentTooLong;
        if (10 + comment.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_MINISIGN_VERIFY_RESPONSE;
        self.valid[0] = if (valid) 1 else 0;

        mem.writeInt(u32, self.comment_len[0..4], @intCast(comment.len), .big);

        @memcpy(workspace[10 .. 10 + comment.len], comment);
        self.comment = workspace[10 .. 10 + comment.len];

        const msg_len = 1 + 1 + 4 + comment.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const MinisignVerifyResponse) !void {
        if (self.msg_type[0] != BASED_AGENT_MINISIGN_VERIFY_RESPONSE) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const MinisignVerifyResponse) []const u8 {
        const total_len = 4 + 1 + 1 + 4 + self.comment.len;
        return self.length.ptr[0..total_len];
    }
};
