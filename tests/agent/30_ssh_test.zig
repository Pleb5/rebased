// test/agent/30_ssh_test.zig - SSH agent compatibility messages

const std = @import("std");
const testing = std.testing;
const based = @import("based");

const ssh = based.agent.messages.ssh;

// ============================================================================
// FailureResponse Tests
// ============================================================================

test "ag:30:01 FailureResponse: init and set" {
    var buffer: [64]u8 = undefined;

    var response = ssh.FailureResponse.init(&buffer);
    response.set();

    const bytes = response.asBytes();
    try testing.expectEqual(@as(usize, 5), bytes.len);

    const length = std.mem.readInt(u32, bytes[0..4], .big);
    try testing.expectEqual(@as(u32, 1), length);
    try testing.expectEqual(@as(u8, ssh.SSH_AGENT_FAILURE), bytes[4]);
}

test "ag:30:02 FailureResponse: validate" {
    var buffer: [64]u8 = undefined;

    var response = ssh.FailureResponse.init(&buffer);
    response.set();

    try response.validate();
}

test "ag:30:03 FailureResponse: round-trip" {
    var buffer: [64]u8 = undefined;

    var response1 = ssh.FailureResponse.init(&buffer);
    response1.set();
    const bytes = response1.asBytes();

    var response2 = ssh.FailureResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualSlices(u8, bytes, response2.asBytes());
}

// ============================================================================
// RequestIdentities Tests
// ============================================================================

test "ag:30:04 RequestIdentities: init and set" {
    var buffer: [64]u8 = undefined;

    var request = ssh.RequestIdentities.init(&buffer);
    request.set();

    const bytes = request.asBytes();
    try testing.expectEqual(@as(usize, 5), bytes.len);
    try testing.expectEqual(@as(u8, ssh.SSH_AGENT_REQUEST_IDENTITIES), bytes[4]);
}

test "ag:30:05 RequestIdentities: validate" {
    var buffer: [64]u8 = undefined;

    var request = ssh.RequestIdentities.init(&buffer);
    request.set();

    try request.validate();
}

test "ag:30:06 RequestIdentities: round-trip" {
    var buffer: [64]u8 = undefined;

    var request1 = ssh.RequestIdentities.init(&buffer);
    request1.set();
    const bytes = request1.asBytes();

    var request2 = ssh.RequestIdentities.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualSlices(u8, bytes, request2.asBytes());
}

// ============================================================================
// IdentitiesAnswer Tests
// ============================================================================

test "ag:30:07 IdentitiesAnswer: setEmpty" {
    var buffer: [64]u8 = undefined;

    var answer = ssh.IdentitiesAnswer.init(&buffer);
    answer.setEmpty();

    const bytes = answer.asBytes();
    try testing.expectEqual(@as(usize, 9), bytes.len);
    try testing.expectEqual(@as(u8, ssh.SSH_AGENT_IDENTITIES_ANSWER), bytes[4]);

    const count = std.mem.readInt(u32, bytes[5..9], .big);
    try testing.expectEqual(@as(u32, 0), count);
}

test "ag:30:08 IdentitiesAnswer: validate" {
    var buffer: [64]u8 = undefined;

    var answer = ssh.IdentitiesAnswer.init(&buffer);
    answer.setEmpty();

    try answer.validate();
}

test "ag:30:09 IdentitiesAnswer: buildFromAllowed with no file" {
    var buffer: [2048]u8 = undefined;

    var answer = ssh.IdentitiesAnswer.init(&buffer);

    const empty_content = "";
    try answer.buildFromAllowed(empty_content, &buffer);

    const bytes = answer.asBytes();
    try testing.expectEqual(@as(u8, ssh.SSH_AGENT_IDENTITIES_ANSWER), bytes[4]);

    const count = std.mem.readInt(u32, bytes[5..9], .big);
    try testing.expectEqual(@as(u32, 0), count);
}

test "ag:30:10 IdentitiesAnswer: buildFromAllowed with comments and empty lines" {
    var buffer: [2048]u8 = undefined;

    var answer = ssh.IdentitiesAnswer.init(&buffer);

    const content =
        \\# This is a comment
        \\
        \\# Another comment
    ;

    try answer.buildFromAllowed(content, &buffer);

    const count = std.mem.readInt(u32, buffer[5..9], .big);
    try testing.expectEqual(@as(u32, 0), count);
}

test "ag:30:11 IdentitiesAnswer: buildFromAllowed with valid entry" {
    var buffer: [2048]u8 = undefined;

    var answer = ssh.IdentitiesAnswer.init(&buffer);

    // Valid SSH ed25519 key entry (base64 encoded ssh-ed25519 key blob)
    const content = "testkey namespaces=\"git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAII8Ku6vREH7P3xXnPVyZR4zUdv2e8s0jLqQLJPVLPD5W\n";

    try answer.buildFromAllowed(content, &buffer);

    const count = std.mem.readInt(u32, buffer[5..9], .big);
    try testing.expectEqual(@as(u32, 1), count);
}

test "ag:30:12 IdentitiesAnswer: round-trip empty" {
    var buffer: [64]u8 = undefined;

    var answer1 = ssh.IdentitiesAnswer.init(&buffer);
    answer1.setEmpty();
    const bytes = answer1.asBytes();

    var answer2 = ssh.IdentitiesAnswer.init(@constCast(bytes));
    try answer2.validate();

    const count = std.mem.readInt(u32, answer2.count[0..4], .big);
    try testing.expectEqual(@as(u32, 0), count);
}

// ============================================================================
// AuthRequest Tests
// ============================================================================

test "ag:30:13 AuthRequest: init from buffer" {
    var buffer: [256]u8 = undefined;

    // Manually construct a valid auth request
    // [length][type][blob_len][blob][data_len][data][flags]
    var pos: usize = 0;

    // Length (will fill later)
    pos += 4;

    // Type
    buffer[pos] = ssh.SSH_AGENT_AUTH_REQUEST;
    pos += 1;

    // Blob length + blob (32 bytes)
    std.mem.writeInt(u32, buffer[pos..][0..4], 32, .big);
    pos += 4;
    @memset(buffer[pos .. pos + 32], 0xAA);
    pos += 32;

    // Data length + data (16 bytes)
    std.mem.writeInt(u32, buffer[pos..][0..4], 16, .big);
    pos += 4;
    @memset(buffer[pos .. pos + 16], 0xBB);
    pos += 16;

    // Flags
    std.mem.writeInt(u32, buffer[pos..][0..4], 0, .big);
    pos += 4;

    // Write length
    const msg_len = pos - 4;
    std.mem.writeInt(u32, buffer[0..4], @intCast(msg_len), .big);

    // Parse it
    var request = ssh.AuthRequest.init(buffer[0..pos]);
    try request.validate();

    try testing.expectEqual(@as(usize, 32), request.key_blob.len);
    try testing.expectEqual(@as(usize, 16), request.data.len);
}

test "ag:30:14 AuthRequest: asBytes" {
    var buffer: [256]u8 = undefined;

    // Build request
    var pos: usize = 0;
    std.mem.writeInt(u32, buffer[pos..][0..4], 61, .big); // length
    pos += 4;
    buffer[pos] = ssh.SSH_AGENT_AUTH_REQUEST;
    pos += 1;
    std.mem.writeInt(u32, buffer[pos..][0..4], 32, .big);
    pos += 4;
    @memset(buffer[pos .. pos + 32], 0xAA);
    pos += 32;
    std.mem.writeInt(u32, buffer[pos..][0..4], 16, .big);
    pos += 4;
    @memset(buffer[pos .. pos + 16], 0xBB);
    pos += 16;
    std.mem.writeInt(u32, buffer[pos..][0..4], 0, .big);
    pos += 4;

    var request = ssh.AuthRequest.init(buffer[0..pos]);
    const bytes = request.asBytes();

    try testing.expectEqual(pos, bytes.len);
}

// ============================================================================
// AuthResponse Tests
// ============================================================================

test "ag:30:15 AuthResponse: init and setSignature" {
    var buffer: [512]u8 = undefined;

    var response = ssh.AuthResponse.init(&buffer);

    const sig_blob = "fake_signature_blob";
    try response.setSignature(sig_blob, &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, ssh.SSH_AGENT_AUTH_RESPONSE), bytes[4]);

    const sig_len = std.mem.readInt(u32, bytes[5..9], .big);
    try testing.expectEqual(@as(u32, sig_blob.len), sig_len);

    try testing.expectEqualStrings(sig_blob, response.signature);
}

test "ag:30:16 AuthResponse: validate" {
    var buffer: [512]u8 = undefined;

    var response = ssh.AuthResponse.init(&buffer);
    try response.setSignature("test_sig", &buffer);

    try response.validate();
}

test "ag:30:17 AuthResponse: round-trip" {
    var buffer: [512]u8 = undefined;

    const sig = "test_signature_data";

    var response1 = ssh.AuthResponse.init(&buffer);
    try response1.setSignature(sig, &buffer);
    const bytes = response1.asBytes();

    var response2 = ssh.AuthResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualStrings(sig, response2.signature);
}

test "ag:30:18 AuthResponse: empty signature" {
    var buffer: [512]u8 = undefined;

    var response = ssh.AuthResponse.init(&buffer);
    try response.setSignature("", &buffer);

    try testing.expectEqual(@as(usize, 0), response.signature.len);
}

test "ag:30:19 AuthResponse: buffer too small" {
    var buffer: [10]u8 = undefined;

    var response = ssh.AuthResponse.init(&buffer);

    try testing.expectError(error.BufferTooSmall, response.setSignature("toolong", &buffer));
}
