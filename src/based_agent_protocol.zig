// SSH Agent Protocol Implementation
//
// Pure protocol handling with minimal allocations using fixed workspace buffers.
// Implements SSH Agent Protocol (RFC 4251 / draft-miller-ssh-agent)

const std = @import("std");
const mem = std.mem;

// SSH Agent Protocol Message Types
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;

// Custom Based Agent Messages
pub const BASED_AGENTC_TTY_UPDATE: u8 = 200;

// Fixed workspace for protocol operations (8KB)
pub const ProtocolWorkspace = struct {
    data: [8192]u8 align(4096),

    pub fn init() ProtocolWorkspace {
        return .{ .data = undefined };
    }
};

/// Extract public key (32 bytes) from SSH wire format blob
pub fn extractPubkeyFromBlob(blob: []const u8) ![32]u8 {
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

/// Build SSH wire format public key blob in workspace
pub fn buildPublicKeyBlob(workspace: []u8, pubkey: *const [32]u8) ![]u8 {
    const key_type = "ssh-ed25519";
    const blob_len = 4 + key_type.len + 4 + 32;

    if (workspace.len < blob_len) return error.WorkspaceTooSmall;

    var pos: usize = 0;
    mem.writeInt(u32, workspace[pos..][0..4], @intCast(key_type.len), .big);
    pos += 4;
    @memcpy(workspace[pos .. pos + key_type.len], key_type);
    pos += key_type.len;

    mem.writeInt(u32, workspace[pos..][0..4], 32, .big);
    pos += 4;
    @memcpy(workspace[pos .. pos + 32], pubkey);

    return workspace[0..blob_len];
}

/// Build REQUEST_IDENTITIES response (empty or single key)
pub fn buildIdentitiesResponse(workspace: []u8, blob: ?[]const u8, comment: ?[]const u8) ![]u8 {
    const count: u32 = if (blob != null) 1 else 0;

    var size: usize = 5; // length + type + count
    if (blob) |b| {
        size += 4 + b.len; // blob length + blob
        size += 4 + (comment orelse "").len; // comment length + comment
    }

    if (workspace.len < size) return error.WorkspaceTooSmall;

    var pos: usize = 0;
    mem.writeInt(u32, workspace[pos..][0..4], @intCast(size), .big);
    pos += 4;

    workspace[pos] = SSH_AGENT_IDENTITIES_ANSWER;
    pos += 1;

    mem.writeInt(u32, workspace[pos..][0..4], count, .big);
    pos += 4;

    if (blob) |b| {
        mem.writeInt(u32, workspace[pos..][0..4], @intCast(b.len), .big);
        pos += 4;
        @memcpy(workspace[pos .. pos + b.len], b);
        pos += b.len;

        const c = comment orelse "";
        mem.writeInt(u32, workspace[pos..][0..4], @intCast(c.len), .big);
        pos += 4;
        if (c.len > 0) {
            @memcpy(workspace[pos .. pos + c.len], c);
            pos += c.len;
        }
    }

    return workspace[0..pos];
}

/// Build SIGN_RESPONSE with signature
pub fn buildSignResponse(workspace: []u8, signature: []const u8) ![]u8 {
    const sig_type = "ssh-ed25519";

    const sig_blob_len = 4 + sig_type.len + 4 + signature.len;
    const response_len = 4 + 1 + 4 + sig_blob_len;

    if (workspace.len < response_len) return error.WorkspaceTooSmall;

    var pos: usize = 0;
    mem.writeInt(u32, workspace[pos..][0..4], @intCast(response_len - 4), .big);
    pos += 4;

    workspace[pos] = SSH_AGENT_SIGN_RESPONSE;
    pos += 1;

    mem.writeInt(u32, workspace[pos..][0..4], @intCast(sig_blob_len), .big);
    pos += 4;

    mem.writeInt(u32, workspace[pos..][0..4], @intCast(sig_type.len), .big);
    pos += 4;
    @memcpy(workspace[pos .. pos + sig_type.len], sig_type);
    pos += sig_type.len;

    mem.writeInt(u32, workspace[pos..][0..4], @intCast(signature.len), .big);
    pos += 4;
    @memcpy(workspace[pos .. pos + signature.len], signature);
    pos += signature.len;

    return workspace[0..pos];
}

/// Build FAILURE response
pub fn buildFailureResponse(workspace: []u8) ![]u8 {
    if (workspace.len < 5) return error.WorkspaceTooSmall;

    mem.writeInt(u32, workspace[0..4], 1, .big);
    workspace[4] = SSH_AGENT_FAILURE;
    return workspace[0..5];
}

/// Build SUCCESS response
pub fn buildSuccessResponse(workspace: []u8) ![]u8 {
    if (workspace.len < 5) return error.WorkspaceTooSmall;

    mem.writeInt(u32, workspace[0..4], 1, .big);
    workspace[4] = SSH_AGENT_SUCCESS;
    return workspace[0..5];
}

/// Parse SIGN_REQUEST to extract key blob and data to sign
pub const SignRequest = struct {
    key_blob: []const u8,
    data: []const u8,
    flags: u32,
};

pub fn parseSignRequest(message: []const u8) !SignRequest {
    var pos: usize = 0;

    if (pos + 4 > message.len) return error.InvalidMessage;
    const blob_len = mem.readInt(u32, message[pos..][0..4], .big);
    pos += 4;

    if (pos + blob_len > message.len) return error.InvalidMessage;
    const key_blob = message[pos .. pos + blob_len];
    pos += blob_len;

    if (pos + 4 > message.len) return error.InvalidMessage;
    const data_len = mem.readInt(u32, message[pos..][0..4], .big);
    pos += 4;

    if (pos + data_len > message.len) return error.InvalidMessage;
    const data = message[pos .. pos + data_len];
    pos += data_len;

    const flags = if (pos + 4 <= message.len)
        mem.readInt(u32, message[pos..][0..4], .big)
    else
        0;

    return SignRequest{
        .key_blob = key_blob,
        .data = data,
        .flags = flags,
    };
}

/// Parse allowed signers file format
/// Returns key name if public key matches, null otherwise
pub fn findKeyInAllowed(allowed_content: []const u8, target_pubkey: *const [32]u8, out_name: []u8) ?[]const u8 {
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

        // Decode base64 public key
        var decode_buf: [256]u8 = undefined;
        const decoder = std.base64.standard.Decoder;
        const decoded_size = decoder.calcSizeForSlice(pubkey_b64) catch continue;
        decoder.decode(decode_buf[0..decoded_size], pubkey_b64) catch continue;

        // Extract 32-byte pubkey from SSH wire format
        var pos: usize = 0;
        if (pos + 4 > decoded_size) continue;
        const type_len = mem.readInt(u32, decode_buf[pos..][0..4], .big);
        pos += 4;

        if (pos + type_len > decoded_size) continue;
        pos += type_len;

        if (pos + 4 > decoded_size) continue;
        const key_len = mem.readInt(u32, decode_buf[pos..][0..4], .big);
        pos += 4;

        if (key_len != 32 or pos + 32 > decoded_size) continue;

        const pubkey = decode_buf[pos .. pos + 32];

        if (mem.eql(u8, pubkey, target_pubkey)) {
            if (key_name.len > out_name.len) return null;
            @memcpy(out_name[0..key_name.len], key_name);
            return out_name[0..key_name.len];
        }
    }

    return null;
}
