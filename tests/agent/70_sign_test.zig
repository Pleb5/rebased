// test/agent/70_sign_test.zig - Signing operation messages

const std = @import("std");
const testing = std.testing;
const based = @import("based");

const sign = based.agent.messages.sign;

// ============================================================================
// NostrSignRequest Tests
// ============================================================================

test "ag:70:01 NostrSignRequest: init and setNameAndHash" {
    var buffer: [512]u8 = undefined;

    var request = sign.NostrSignRequest.init(&buffer);

    const hash: [32]u8 = [_]u8{0xAA} ** 32;
    try request.setNameAndHash("testkey", &hash, &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 13);

    try testing.expectEqual(@as(u8, sign.BASED_AGENT_NOSTR_SIGN_REQUEST), bytes[4]);
    try testing.expectEqualStrings("testkey", request.name);
    try testing.expectEqual(@as(usize, 32), request.hash.len);
}

test "ag:70:02 NostrSignRequest: validate" {
    var buffer: [512]u8 = undefined;

    var request = sign.NostrSignRequest.init(&buffer);
    const hash: [32]u8 = [_]u8{0xBB} ** 32;
    try request.setNameAndHash("key", &hash, &buffer);

    try request.validate();
}

test "ag:70:03 NostrSignRequest: round-trip" {
    var buffer: [512]u8 = undefined;

    const name = "mykey";
    const hash: [32]u8 = [_]u8{0xCC} ** 32;

    var request1 = sign.NostrSignRequest.init(&buffer);
    try request1.setNameAndHash(name, &hash, &buffer);
    const bytes = request1.asBytes();

    var request2 = sign.NostrSignRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
    try testing.expectEqualSlices(u8, &hash, request2.hash);
}

test "ag:70:04 NostrSignRequest: buffer too small" {
    var buffer: [30]u8 = undefined;

    var request = sign.NostrSignRequest.init(&buffer);
    const hash: [32]u8 = [_]u8{0xDD} ** 32;

    try testing.expectError(error.BufferTooSmall, request.setNameAndHash("toolongname", &hash, &buffer));
}

// ============================================================================
// NostrSignResponse Tests
// ============================================================================

test "ag:70:05 NostrSignResponse: init and setSignature" {
    var buffer: [512]u8 = undefined;

    var response = sign.NostrSignResponse.init(&buffer);

    const sig: [64]u8 = [_]u8{0xEE} ** 64;
    try response.setSignature(&sig);

    const bytes = response.asBytes();
    try testing.expectEqual(@as(usize, 69), bytes.len); // 4 + 1 + 64

    try testing.expectEqual(@as(u8, sign.BASED_AGENT_NOSTR_SIGN_RESPONSE), bytes[4]);
    try testing.expectEqualSlices(u8, &sig, response.signature);
}

test "ag:70:06 NostrSignResponse: validate" {
    var buffer: [512]u8 = undefined;

    var response = sign.NostrSignResponse.init(&buffer);
    const sig: [64]u8 = [_]u8{0xFF} ** 64;
    try response.setSignature(&sig);

    try response.validate();
}

test "ag:70:07 NostrSignResponse: round-trip" {
    var buffer: [512]u8 = undefined;

    const sig: [64]u8 = [_]u8{0x42} ** 64;

    var response1 = sign.NostrSignResponse.init(&buffer);
    try response1.setSignature(&sig);
    const bytes = response1.asBytes();

    var response2 = sign.NostrSignResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualSlices(u8, &sig, response2.signature);
}

// ============================================================================
// SshSignRequest Tests
// ============================================================================

test "ag:70:08 SshSignRequest: init and setFields" {
    var buffer: [1024]u8 = undefined;

    var request = sign.SshSignRequest.init(&buffer);

    const payload = "data to sign";
    const namespace = "git";
    try request.setFields("sshkey", payload, namespace, &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 20);

    try testing.expectEqual(@as(u8, sign.BASED_AGENT_SSH_SIGN_REQUEST), bytes[4]);
    try testing.expectEqualStrings("sshkey", request.name);
    try testing.expectEqualStrings(payload, request.payload);
    try testing.expectEqualStrings(namespace, request.namespace);
}

test "ag:70:09 SshSignRequest: validate" {
    var buffer: [1024]u8 = undefined;

    var request = sign.SshSignRequest.init(&buffer);
    try request.setFields("key", "data", "file", &buffer);

    try request.validate();
}

test "ag:70:10 SshSignRequest: round-trip" {
    var buffer: [1024]u8 = undefined;

    const name = "mykey";
    const payload = "test payload";
    const namespace = "test";

    var request1 = sign.SshSignRequest.init(&buffer);
    try request1.setFields(name, payload, namespace, &buffer);
    const bytes = request1.asBytes();

    var request2 = sign.SshSignRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
    try testing.expectEqualStrings(payload, request2.payload);
    try testing.expectEqualStrings(namespace, request2.namespace);
}

test "ag:70:11 SshSignRequest: empty namespace allowed" {
    var buffer: [1024]u8 = undefined;

    var request = sign.SshSignRequest.init(&buffer);
    try request.setFields("key", "data", "", &buffer);

    try testing.expectEqual(@as(usize, 0), request.namespace.len);
}

test "ag:70:12 SshSignRequest: buffer too small" {
    var buffer: [30]u8 = undefined;

    var request = sign.SshSignRequest.init(&buffer);

    try testing.expectError(error.BufferTooSmall, request.setFields("key", "long payload data", "namespace", &buffer));
}

// ============================================================================
// SshSignResponse Tests
// ============================================================================

test "ag:70:13 SshSignResponse: init and setSignature" {
    var buffer: [1024]u8 = undefined;

    var response = sign.SshSignResponse.init(&buffer);

    const sig = "armored_ssh_signature_data";
    try response.setSignature(sig, &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, sign.BASED_AGENT_SSH_SIGN_RESPONSE), bytes[4]);
    try testing.expectEqualStrings(sig, response.signature);
}

test "ag:70:14 SshSignResponse: validate" {
    var buffer: [1024]u8 = undefined;

    var response = sign.SshSignResponse.init(&buffer);
    try response.setSignature("test_sig", &buffer);

    try response.validate();
}

test "ag:70:15 SshSignResponse: round-trip" {
    var buffer: [1024]u8 = undefined;

    const sig = "ssh_signature_blob_data";

    var response1 = sign.SshSignResponse.init(&buffer);
    try response1.setSignature(sig, &buffer);
    const bytes = response1.asBytes();

    var response2 = sign.SshSignResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualStrings(sig, response2.signature);
}

// ============================================================================
// MinisignSignRequest Tests
// ============================================================================

test "ag:70:16 MinisignSignRequest: init and setFields" {
    var buffer: [2048]u8 = undefined;

    var request = sign.MinisignSignRequest.init(&buffer);

    const blake2b: [64]u8 = [_]u8{0x11} ** 64;
    const sha256: [32]u8 = [_]u8{0x22} ** 32;
    const filename = "test.txt";
    const tag = "trusted comment";

    try request.setFields("minisignkey", &blake2b, &sha256, filename, tag, &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 100);

    try testing.expectEqual(@as(u8, sign.BASED_AGENT_MINISIGN_SIGN_REQUEST), bytes[4]);
    try testing.expectEqualStrings("minisignkey", request.name);
    try testing.expectEqualSlices(u8, &blake2b, request.blake2b_hash);
    try testing.expectEqualSlices(u8, &sha256, request.sha256_hash);
    try testing.expectEqualStrings(filename, request.filename);
    try testing.expectEqualStrings(tag, request.tag);
}

test "ag:70:17 MinisignSignRequest: validate" {
    var buffer: [2048]u8 = undefined;

    var request = sign.MinisignSignRequest.init(&buffer);

    const blake2b: [64]u8 = [_]u8{0x33} ** 64;
    const sha256: [32]u8 = [_]u8{0x44} ** 32;

    try request.setFields("key", &blake2b, &sha256, "file.dat", "comment", &buffer);

    try request.validate();
}

test "ag:70:18 MinisignSignRequest: round-trip" {
    var buffer: [2048]u8 = undefined;

    const name = "mykey";
    const blake2b: [64]u8 = [_]u8{0x55} ** 64;
    const sha256: [32]u8 = [_]u8{0x66} ** 32;
    const filename = "document.pdf";
    const tag = "verified data";

    var request1 = sign.MinisignSignRequest.init(&buffer);
    try request1.setFields(name, &blake2b, &sha256, filename, tag, &buffer);
    const bytes = request1.asBytes();

    var request2 = sign.MinisignSignRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
    try testing.expectEqualSlices(u8, &blake2b, request2.blake2b_hash);
    try testing.expectEqualSlices(u8, &sha256, request2.sha256_hash);
    try testing.expectEqualStrings(filename, request2.filename);
    try testing.expectEqualStrings(tag, request2.tag);
}

test "ag:70:19 MinisignSignRequest: empty tag allowed" {
    var buffer: [2048]u8 = undefined;

    var request = sign.MinisignSignRequest.init(&buffer);

    const blake2b: [64]u8 = [_]u8{0x77} ** 64;
    const sha256: [32]u8 = [_]u8{0x88} ** 32;

    try request.setFields("key", &blake2b, &sha256, "file", "", &buffer);

    try testing.expectEqual(@as(usize, 0), request.tag.len);
}

test "ag:70:20 MinisignSignRequest: buffer too small" {
    var buffer: [50]u8 = undefined;

    var request = sign.MinisignSignRequest.init(&buffer);

    const blake2b: [64]u8 = [_]u8{0x99} ** 64;
    const sha256: [32]u8 = [_]u8{0xAA} ** 32;

    try testing.expectError(error.BufferTooSmall, request.setFields("key", &blake2b, &sha256, "file", "tag", &buffer));
}

// ============================================================================
// MinisignSignResponse Tests
// ============================================================================

test "ag:70:21 MinisignSignResponse: init and setSignature" {
    var buffer: [2048]u8 = undefined;

    var response = sign.MinisignSignResponse.init(&buffer);

    const sig = "minisign_signature_base64_encoded_data";
    try response.setSignature(sig, &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, sign.BASED_AGENT_MINISIGN_SIGN_RESPONSE), bytes[4]);
    try testing.expectEqualStrings(sig, response.signature);
}

test "ag:70:22 MinisignSignResponse: validate" {
    var buffer: [2048]u8 = undefined;

    var response = sign.MinisignSignResponse.init(&buffer);
    try response.setSignature("signature_data", &buffer);

    try response.validate();
}

test "ag:70:23 MinisignSignResponse: round-trip" {
    var buffer: [2048]u8 = undefined;

    const sig = "base64_minisign_signature";

    var response1 = sign.MinisignSignResponse.init(&buffer);
    try response1.setSignature(sig, &buffer);
    const bytes = response1.asBytes();

    var response2 = sign.MinisignSignResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualStrings(sig, response2.signature);
}
