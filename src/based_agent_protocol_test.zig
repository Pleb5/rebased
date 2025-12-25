// Tests for SSH Agent Protocol Implementation
// Tests pure protocol functions with workspace buffers

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const protocol = @import("based_agent_protocol.zig");

test "extractPubkeyFromBlob - valid blob" {
    // Build a valid SSH wire format public key blob
    var blob: [51]u8 = undefined;
    var pos: usize = 0;

    // Key type string length
    const key_type = "ssh-ed25519";
    mem.writeInt(u32, blob[pos..][0..4], @intCast(key_type.len), .big);
    pos += 4;

    // Key type string
    @memcpy(blob[pos .. pos + key_type.len], key_type);
    pos += key_type.len;

    // Public key length
    mem.writeInt(u32, blob[pos..][0..4], 32, .big);
    pos += 4;

    // Public key (32 bytes of test data)
    const expected_pubkey = [_]u8{0xAA} ** 32;
    @memcpy(blob[pos .. pos + 32], &expected_pubkey);

    const pubkey = try protocol.extractPubkeyFromBlob(&blob);
    try testing.expectEqualSlices(u8, &expected_pubkey, &pubkey);
}

test "extractPubkeyFromBlob - invalid blob too short" {
    var blob: [3]u8 = undefined;
    try testing.expectError(error.InvalidBlob, protocol.extractPubkeyFromBlob(&blob));
}

test "extractPubkeyFromBlob - invalid key length" {
    var blob: [51]u8 = undefined;
    var pos: usize = 0;

    const key_type = "ssh-ed25519";
    mem.writeInt(u32, blob[pos..][0..4], @intCast(key_type.len), .big);
    pos += 4;
    @memcpy(blob[pos .. pos + key_type.len], key_type);
    pos += key_type.len;

    // Wrong key length (16 instead of 32)
    mem.writeInt(u32, blob[pos..][0..4], 16, .big);

    try testing.expectError(error.InvalidBlob, protocol.extractPubkeyFromBlob(&blob));
}

test "buildPublicKeyBlob - valid pubkey" {
    var workspace: [256]u8 = undefined;
    const pubkey = [_]u8{0xBB} ** 32;

    const blob = try protocol.buildPublicKeyBlob(&workspace, &pubkey);

    // Verify the blob structure
    var pos: usize = 0;

    // Check key type length
    const type_len = mem.readInt(u32, blob[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(@as(u32, 11), type_len); // "ssh-ed25519" length

    // Check key type
    try testing.expectEqualSlices(u8, "ssh-ed25519", blob[pos .. pos + 11]);
    pos += 11;

    // Check key length
    const key_len = mem.readInt(u32, blob[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(@as(u32, 32), key_len);

    // Check key data
    try testing.expectEqualSlices(u8, &pubkey, blob[pos .. pos + 32]);
}

test "buildIdentitiesResponse - empty list" {
    var workspace: [256]u8 = undefined;

    const response = try protocol.buildIdentitiesResponse(&workspace, null, null);

    // Parse response
    var pos: usize = 0;
    _ = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;

    const msg_type = response[pos];
    pos += 1;
    try testing.expectEqual(protocol.SSH_AGENT_IDENTITIES_ANSWER, msg_type);

    const count = mem.readInt(u32, response[pos..][0..4], .big);
    try testing.expectEqual(@as(u32, 0), count);
}

test "buildIdentitiesResponse - single key" {
    var workspace: [512]u8 = undefined;

    // Build a test blob
    const pubkey = [_]u8{0xCC} ** 32;
    var blob_workspace: [256]u8 = undefined;
    const blob = try protocol.buildPublicKeyBlob(&blob_workspace, &pubkey);
    const comment = "test-key";

    const response = try protocol.buildIdentitiesResponse(&workspace, blob, comment);

    // Parse response
    var pos: usize = 0;
    _ = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;

    const msg_type = response[pos];
    pos += 1;
    try testing.expectEqual(protocol.SSH_AGENT_IDENTITIES_ANSWER, msg_type);

    const count = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(@as(u32, 1), count);

    // Check blob
    const blob_len = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(blob_len, @as(u32, @intCast(blob.len)));
    try testing.expectEqualSlices(u8, blob, response[pos .. pos + blob.len]);
    pos += blob.len;

    // Check comment
    const comment_len = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(@as(u32, comment.len), comment_len);
    try testing.expectEqualSlices(u8, comment, response[pos .. pos + comment.len]);
}

test "buildSignResponse - valid signature" {
    var workspace: [512]u8 = undefined;
    const signature = [_]u8{0xDD} ** 64;

    const response = try protocol.buildSignResponse(&workspace, &signature);

    // Parse response
    var pos: usize = 0;
    _ = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;

    const msg_type = response[pos];
    pos += 1;
    try testing.expectEqual(protocol.SSH_AGENT_SIGN_RESPONSE, msg_type);

    // Check signature blob length
    _ = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;

    // Check algorithm type
    const algo_len = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(@as(u32, 11), algo_len);
    try testing.expectEqualSlices(u8, "ssh-ed25519", response[pos .. pos + 11]);
    pos += 11;

    // Check signature
    const sig_len = mem.readInt(u32, response[pos..][0..4], .big);
    pos += 4;
    try testing.expectEqual(@as(u32, 64), sig_len);
    try testing.expectEqualSlices(u8, &signature, response[pos .. pos + 64]);
}

test "buildFailureResponse" {
    var workspace: [16]u8 = undefined;
    const response = try protocol.buildFailureResponse(&workspace);

    try testing.expectEqual(@as(usize, 5), response.len);

    const msg_len = mem.readInt(u32, response[0..4], .big);
    try testing.expectEqual(@as(u32, 1), msg_len);

    try testing.expectEqual(protocol.SSH_AGENT_FAILURE, response[4]);
}

test "buildSuccessResponse" {
    var workspace: [16]u8 = undefined;
    const response = try protocol.buildSuccessResponse(&workspace);

    try testing.expectEqual(@as(usize, 5), response.len);

    const msg_len = mem.readInt(u32, response[0..4], .big);
    try testing.expectEqual(@as(u32, 1), msg_len);

    try testing.expectEqual(protocol.SSH_AGENT_SUCCESS, response[4]);
}

test "parseSignRequest - valid request" {
    // Build a valid sign request
    var message: [256]u8 = undefined;
    var pos: usize = 0;

    // Build key blob
    const pubkey = [_]u8{0xEE} ** 32;
    var blob_workspace: [128]u8 = undefined;
    const blob = try protocol.buildPublicKeyBlob(&blob_workspace, &pubkey);

    // Key blob length + blob
    mem.writeInt(u32, message[pos..][0..4], @intCast(blob.len), .big);
    pos += 4;
    @memcpy(message[pos .. pos + blob.len], blob);
    pos += blob.len;

    // Data to sign
    const data = "test data to sign";
    mem.writeInt(u32, message[pos..][0..4], @intCast(data.len), .big);
    pos += 4;
    @memcpy(message[pos .. pos + data.len], data);
    pos += data.len;

    // Flags
    mem.writeInt(u32, message[pos..][0..4], 0, .big);
    pos += 4;

    const req = try protocol.parseSignRequest(message[0..pos]);

    try testing.expectEqualSlices(u8, blob, req.key_blob);
    try testing.expectEqualSlices(u8, data, req.data);
    try testing.expectEqual(@as(u32, 0), req.flags);
}

test "parseSignRequest - missing flags" {
    // Build request without flags (should default to 0)
    var message: [256]u8 = undefined;
    var pos: usize = 0;

    const pubkey = [_]u8{0xFF} ** 32;
    var blob_workspace: [128]u8 = undefined;
    const blob = try protocol.buildPublicKeyBlob(&blob_workspace, &pubkey);

    mem.writeInt(u32, message[pos..][0..4], @intCast(blob.len), .big);
    pos += 4;
    @memcpy(message[pos .. pos + blob.len], blob);
    pos += blob.len;

    const data = "test";
    mem.writeInt(u32, message[pos..][0..4], @intCast(data.len), .big);
    pos += 4;
    @memcpy(message[pos .. pos + data.len], data);
    pos += data.len;

    const req = try protocol.parseSignRequest(message[0..pos]);
    try testing.expectEqual(@as(u32, 0), req.flags);
}

test "findKeyInAllowed - match found" {
    const allowed_content =
        \\# Test allowed signers file
        \\alice namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT
        \\bob namespaces="git,ssh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFcQvqTRshXN+xLh5QPjvbN8L6WX0CKPQg3v0gNAJQNd
        \\
    ;

    // Decode the base64 public key for alice
    const alice_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT";
    var decode_buf: [256]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const decoded_size = try decoder.calcSizeForSlice(alice_b64);
    try decoder.decode(decode_buf[0..decoded_size], alice_b64);
    const decoded = decode_buf[0..decoded_size];

    // Extract the 32-byte pubkey from SSH wire format
    var decode_pos: usize = 0;
    const type_len = mem.readInt(u32, decoded[decode_pos..][0..4], .big);
    decode_pos += 4 + type_len;
    _ = mem.readInt(u32, decoded[decode_pos..][0..4], .big);
    decode_pos += 4;

    var alice_pubkey: [32]u8 = undefined;
    @memcpy(&alice_pubkey, decoded[decode_pos .. decode_pos + 32]);

    var name_buf: [256]u8 = undefined;
    const found_name = protocol.findKeyInAllowed(allowed_content, &alice_pubkey, &name_buf);

    try testing.expect(found_name != null);
    try testing.expectEqualSlices(u8, "alice", found_name.?);
}

test "findKeyInAllowed - no match" {
    const allowed_content =
        \\alice namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT
        \\
    ;

    const unknown_pubkey = [_]u8{0x00} ** 32;

    var name_buf: [256]u8 = undefined;
    const found_name = protocol.findKeyInAllowed(allowed_content, &unknown_pubkey, &name_buf);

    try testing.expect(found_name == null);
}

test "findKeyInAllowed - skip comments and empty lines" {
    const allowed_content =
        \\# This is a comment
        \\
        \\alice namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT
        \\# Another comment
        \\
    ;

    const alice_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIHEiV4/vOAN0XG9BdOmchMYZHB3r3YcMkbDHQqMgTZnT";
    var decode_buf: [256]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const decoded_size = try decoder.calcSizeForSlice(alice_b64);
    try decoder.decode(decode_buf[0..decoded_size], alice_b64);
    const decoded = decode_buf[0..decoded_size];

    var decode_pos: usize = 0;
    const type_len = mem.readInt(u32, decoded[decode_pos..][0..4], .big);
    decode_pos += 4 + type_len;
    _ = mem.readInt(u32, decoded[decode_pos..][0..4], .big);
    decode_pos += 4;

    var alice_pubkey: [32]u8 = undefined;
    @memcpy(&alice_pubkey, decoded[decode_pos .. decode_pos + 32]);

    var name_buf: [256]u8 = undefined;
    const found_name = protocol.findKeyInAllowed(allowed_content, &alice_pubkey, &name_buf);

    try testing.expect(found_name != null);
    try testing.expectEqualSlices(u8, "alice", found_name.?);
}
