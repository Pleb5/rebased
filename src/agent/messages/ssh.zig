// agent/messages/ssh.zig - SSH Agent protocol messages

const std = @import("std");
const mem = std.mem;
const fs = std.fs;

const ssh = @import("ssh");
const util = @import("agent_util");
const protocol = @import("agent_messages_protocol");
const Config = @import("config").Config;

const KeyCache = util.KeyCache;

pub const SSH_AGENT_FAILURE = util.SSH_AGENT_FAILURE;
pub const SSH_AGENT_REQUEST_IDENTITIES = util.SSH_AGENT_REQUEST_IDENTITIES;
pub const SSH_AGENT_IDENTITIES_ANSWER = util.SSH_AGENT_IDENTITIES_ANSWER;
pub const SSH_AGENT_AUTH_REQUEST = util.SSH_AGENT_AUTH_REQUEST;
pub const SSH_AGENT_AUTH_RESPONSE = util.SSH_AGENT_AUTH_RESPONSE;

// ============================================================================
// FAILURE Response (5) - SSH Agent legacy
// Wire: [0..4: length=1][4: type=5]
// ============================================================================

pub const FailureResponse = struct {
    length: []u8,
    msg_type: []u8,

    pub fn init(workspace: []u8) FailureResponse {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
        };
    }

    pub fn set(self: *FailureResponse) void {
        mem.writeInt(u32, self.length[0..4], 1, .big);
        self.msg_type[0] = SSH_AGENT_FAILURE;
    }

    pub fn validate(self: *const FailureResponse) !void {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        if (msg_len != 1) return error.InvalidMessage;
        if (self.msg_type[0] != SSH_AGENT_FAILURE) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const FailureResponse) []const u8 {
        return self.length.ptr[0..5];
    }
};

// ============================================================================
// REQUEST_IDENTITIES (11)
// Wire: [0..4: length=1][4: type=11]
// ============================================================================

pub const RequestIdentities = struct {
    length: []u8,
    msg_type: []u8,

    pub fn init(workspace: []u8) RequestIdentities {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
        };
    }

    pub fn set(self: *RequestIdentities) void {
        mem.writeInt(u32, self.length[0..4], 1, .big);
        self.msg_type[0] = SSH_AGENT_REQUEST_IDENTITIES;
    }

    pub fn validate(self: *const RequestIdentities) !void {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        if (msg_len != 1) return error.InvalidMessage;
        if (self.msg_type[0] != SSH_AGENT_REQUEST_IDENTITIES) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const RequestIdentities) []const u8 {
        return self.length.ptr[0..5];
    }

    pub fn handle(
        self: *const RequestIdentities,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        _ = self;
        const allowed_path = try cache.config.allowedPath();
        defer cache.allocator.free(allowed_path);

        const file = std.fs.cwd().openFile(allowed_path, .{}) catch {
            // No allowed file - return empty
            var response = IdentitiesAnswer.init(workspace);
            response.setEmpty();
            return response.asBytes();
        };
        defer file.close();

        const content = try file.readToEndAlloc(cache.allocator, 1024 * 1024);
        defer cache.allocator.free(content);

        // Build identities answer with keys from allowed file
        var response = IdentitiesAnswer.init(workspace);
        try response.buildFromAllowed(content, workspace);
        return response.asBytes();
    }
};

// ============================================================================
// IDENTITIES_ANSWER (12)
// Wire: [0..4: length][4: type=12][5..9: count][entries...]
// ============================================================================

pub const IdentitiesAnswer = struct {
    length: []u8,
    msg_type: []u8,
    count: []u8,

    pub fn init(workspace: []u8) IdentitiesAnswer {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .count = workspace[5..9],
        };
    }

    pub fn setEmpty(self: *IdentitiesAnswer) void {
        self.msg_type[0] = SSH_AGENT_IDENTITIES_ANSWER;
        mem.writeInt(u32, self.count[0..4], 0, .big);
        mem.writeInt(u32, self.length[0..4], 5, .big); // type + count
    }

    pub fn buildFromAllowed(self: *IdentitiesAnswer, allowed_content: []const u8, workspace: []u8) !void {
        self.msg_type[0] = SSH_AGENT_IDENTITIES_ANSWER;

        var pos: usize = 9; // After header: length + type + count
        var count: u32 = 0;

        var lines = mem.splitScalar(u8, allowed_content, '\n');
        while (lines.next()) |line| {
            const trimmed = mem.trim(u8, line, &std.ascii.whitespace);
            if (trimmed.len == 0 or trimmed[0] == '#') continue;

            var parts = mem.splitScalar(u8, trimmed, ' ');
            const key_name = parts.next() orelse continue;
            _ = parts.next() orelse continue; // skip namespaces
            const key_type = parts.next() orelse continue;
            const pubkey_b64 = parts.next() orelse continue;

            if (!mem.eql(u8, key_type, "ssh-ed25519")) continue;

            // Decode base64 public key blob
            var decode_buf: [256]u8 = undefined;
            const decoder = std.base64.standard.Decoder;
            const decoded_size = decoder.calcSizeForSlice(pubkey_b64) catch continue;
            if (decoded_size > decode_buf.len) continue;
            decoder.decode(decode_buf[0..decoded_size], pubkey_b64) catch continue;

            // Write blob_len + blob (already in SSH wire format)
            if (pos + 4 + decoded_size > workspace.len) break;
            mem.writeInt(u32, workspace[pos..][0..4], @intCast(decoded_size), .big);
            pos += 4;
            @memcpy(workspace[pos .. pos + decoded_size], decode_buf[0..decoded_size]);
            pos += decoded_size;

            // Write comment (key name)
            if (pos + 4 + key_name.len > workspace.len) break;
            mem.writeInt(u32, workspace[pos..][0..4], @intCast(key_name.len), .big);
            pos += 4;
            @memcpy(workspace[pos .. pos + key_name.len], key_name);
            pos += key_name.len;

            count += 1;
        }

        mem.writeInt(u32, self.count[0..4], count, .big);
        const msg_len = 1 + 4 + (pos - 9); // type + count + entries
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const IdentitiesAnswer) !void {
        if (self.msg_type[0] != SSH_AGENT_IDENTITIES_ANSWER) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const IdentitiesAnswer) []const u8 {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        return self.length.ptr[0 .. 4 + msg_len];
    }
};

// ============================================================================
// AUTH_REQUEST (13) - Sign request from SSH
// Wire: [0..4: length][4: type=13][5..9: blob_len][blob][data_len][data][flags]
// ============================================================================

pub const AuthRequest = struct {
    length: []u8,
    msg_type: []u8,
    blob_len: []u8,
    key_blob: []u8,
    data_len: []u8,
    data: []u8,
    flags: []u8,

    pub fn init(workspace: []u8) AuthRequest {
        if (workspace.len < 13) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .blob_len = &[_]u8{},
                .key_blob = &[_]u8{},
                .data_len = &[_]u8{},
                .data = &[_]u8{},
                .flags = &[_]u8{},
            };
        }

        const blob_len = mem.readInt(u32, workspace[5..9], .big);
        if (workspace.len < 9 + blob_len + 4) {
            return .{
                .length = workspace[0..4],
                .msg_type = workspace[4..5],
                .blob_len = workspace[5..9],
                .key_blob = &[_]u8{},
                .data_len = &[_]u8{},
                .data = &[_]u8{},
                .flags = &[_]u8{},
            };
        }

        const data_len_pos = 9 + blob_len;
        const data_len = mem.readInt(u32, workspace[data_len_pos..][0..4], .big);
        const data_pos = data_len_pos + 4;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .blob_len = workspace[5..9],
            .key_blob = workspace[9 .. 9 + blob_len],
            .data_len = workspace[data_len_pos..][0..4],
            .data = if (workspace.len >= data_pos + data_len)
                workspace[data_pos .. data_pos + data_len]
            else
                &[_]u8{},
            .flags = if (workspace.len >= data_pos + data_len + 4)
                workspace[data_pos + data_len ..][0..4]
            else
                &[_]u8{},
        };
    }

    pub fn validate(self: *const AuthRequest) !void {
        if (self.msg_type[0] != SSH_AGENT_AUTH_REQUEST) return error.WrongMessageType;
        if (self.key_blob.len == 0 or self.data.len == 0) return error.InvalidMessage;
    }

    pub fn asBytes(self: *const AuthRequest) []const u8 {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        return self.length.ptr[0 .. 4 + msg_len];
    }

    pub fn handle(
        self: *const AuthRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        // Extract pubkey from SSH blob to find key name in allowed signers
        const pubkey = extractPubkeyFromBlob(self.key_blob) catch |err| {
            var err_resp = protocol.ErrorResponse.init(workspace);
            try err_resp.setError(.invalid_field_length, @errorName(err), workspace);
            return err_resp.asBytes();
        };

        // Find key name from allowed signers file
        const key_name = findKeyByPubkey(cache.allocator, cache.config, &pubkey) catch {
            var failure = FailureResponse.init(workspace);
            failure.set();
            return failure.asBytes();
        };
        defer cache.allocator.free(key_name);

        // Load key and sign
        const store = cache.get(key_name) catch {
            var failure = FailureResponse.init(workspace);
            failure.set();
            return failure.asBytes();
        };

        const raw_signature = ssh.signForAgent(store, self.data, cache.allocator) catch {
            var failure = FailureResponse.init(workspace);
            failure.set();
            return failure.asBytes();
        };
        defer cache.allocator.free(raw_signature);

        // Wrap signature in SSH wire format
        var sig_blob_buf: [256]u8 = undefined;
        const sig_blob = try buildSshSignatureBlob(&sig_blob_buf, raw_signature);

        // Build response
        var response = AuthResponse.init(workspace);
        try response.setSignature(sig_blob, workspace);
        return response.asBytes();
    }

    fn buildSshSignatureBlob(buf: []u8, raw_sig: []const u8) ![]const u8 {
        var pos: usize = 0;

        // Write "ssh-ed25519" type string
        const sig_type = "ssh-ed25519";
        mem.writeInt(u32, buf[pos..][0..4], @intCast(sig_type.len), .big);
        pos += 4;
        @memcpy(buf[pos..][0..sig_type.len], sig_type);
        pos += sig_type.len;

        // Write signature blob (should be 64 bytes for Ed25519)
        mem.writeInt(u32, buf[pos..][0..4], @intCast(raw_sig.len), .big);
        pos += 4;
        @memcpy(buf[pos..][0..raw_sig.len], raw_sig);
        pos += raw_sig.len;

        return buf[0..pos];
    }
};

// ============================================================================
// AUTH_RESPONSE (14) - Signature response
// Wire: [0..4: length][4: type=14][5..9: sig_len][sig_blob]
// ============================================================================

pub const AuthResponse = struct {
    length: []u8,
    msg_type: []u8,
    sig_len: []u8,
    signature: []u8,

    pub fn init(workspace: []u8) AuthResponse {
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

    pub fn setSignature(self: *AuthResponse, sig_blob: []const u8, workspace: []u8) !void {
        if (9 + sig_blob.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = SSH_AGENT_AUTH_RESPONSE;
        mem.writeInt(u32, self.sig_len[0..4], @intCast(sig_blob.len), .big);

        @memcpy(workspace[9 .. 9 + sig_blob.len], sig_blob);
        self.signature = workspace[9 .. 9 + sig_blob.len];

        const msg_len = 1 + 4 + sig_blob.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const AuthResponse) !void {
        if (self.msg_type[0] != SSH_AGENT_AUTH_RESPONSE) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const AuthResponse) []const u8 {
        const total_len = 4 + 1 + 4 + self.signature.len;
        return self.length.ptr[0..total_len];
    }
};

// ============================================================================
// Helper functions for SSH agent protocol
// ============================================================================

fn extractPubkeyFromBlob(blob: []const u8) ![32]u8 {
    var pos: usize = 0;

    if (pos + 4 > blob.len) return error.InvalidBlob;
    const type_len = mem.readInt(u32, blob[pos..][0..4], .big);
    pos += 4;

    if (pos + type_len > blob.len) return error.InvalidBlob;
    pos += type_len;

    if (pos + 4 > blob.len) return error.InvalidBlob;
    const key_len = mem.readInt(u32, blob[pos..][0..4], .big);
    pos += 4;

    if (key_len != 32 or pos + 32 > blob.len) return error.InvalidBlob;

    var pubkey: [32]u8 = undefined;
    @memcpy(&pubkey, blob[pos .. pos + 32]);
    return pubkey;
}

fn findKeyByPubkey(allocator: mem.Allocator, config: *Config, pubkey: *const [32]u8) ![]const u8 {
    const allowed_path = try config.allowedPath();
    defer allocator.free(allowed_path);

    const file = try fs.cwd().openFile(allowed_path, .{});
    defer file.close();

    const content = try file.readToEndAlloc(allocator, 1024 * 1024);
    defer allocator.free(content);

    var lines = mem.splitScalar(u8, content, '\n');
    while (lines.next()) |line| {
        const trimmed = mem.trim(u8, line, &std.ascii.whitespace);
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        var parts = mem.splitScalar(u8, trimmed, ' ');
        const key_name = parts.next() orelse continue;
        _ = parts.next() orelse continue; // skip namespaces
        const key_type = parts.next() orelse continue;
        const pubkey_b64 = parts.next() orelse continue;

        if (!mem.eql(u8, key_type, "ssh-ed25519")) continue;

        // Decode and extract pubkey
        var decode_buf: [256]u8 = undefined;
        const decoder = std.base64.standard.Decoder;
        const decoded_size = decoder.calcSizeForSlice(pubkey_b64) catch continue;
        if (decoded_size > decode_buf.len) continue;
        decoder.decode(decode_buf[0..decoded_size], pubkey_b64) catch continue;

        const found_pubkey = extractPubkeyFromBlob(decode_buf[0..decoded_size]) catch continue;

        if (mem.eql(u8, &found_pubkey, pubkey)) {
            return try allocator.dupe(u8, key_name);
        }
    }

    return error.KeyNotFound;
}
