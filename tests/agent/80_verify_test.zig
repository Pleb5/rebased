// test/agent/80_verify_test.zig - Verification operation messages

const std = @import("std");
const testing = std.testing;
const based = @import("based");

const verify = based.agent.messages.verify;

// ============================================================================
// Bip340VerifyRequest Tests
// ============================================================================

test "ag:80:01 Bip340VerifyRequest: init and setFields" {
    var buffer: [256]u8 = undefined;

    var request = verify.Bip340VerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0x11} ** 32;
    const msg_hash: [32]u8 = [_]u8{0x22} ** 32;
    const signature: [64]u8 = [_]u8{0x33} ** 64;

    try request.setFields(&pubkey, &msg_hash, &signature, &buffer);

    const bytes = request.asBytes();
    try testing.expectEqual(@as(usize, 133), bytes.len); // 4 + 1 + 32 + 32 + 64

    try testing.expectEqual(@as(u8, verify.BASED_AGENT_BIP340_VERIFY_REQUEST), bytes[4]);
    try testing.expectEqualSlices(u8, &pubkey, request.pubkey);
    try testing.expectEqualSlices(u8, &msg_hash, request.msg_hash);
    try testing.expectEqualSlices(u8, &signature, request.signature);
}

test "ag:80:02 Bip340VerifyRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = verify.Bip340VerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0xAA} ** 32;
    const msg_hash: [32]u8 = [_]u8{0xBB} ** 32;
    const signature: [64]u8 = [_]u8{0xCC} ** 64;

    try request.setFields(&pubkey, &msg_hash, &signature, &buffer);

    try request.validate();
}

test "ag:80:03 Bip340VerifyRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const pubkey: [32]u8 = [_]u8{0x01} ** 32;
    const msg_hash: [32]u8 = [_]u8{0x02} ** 32;
    const signature: [64]u8 = [_]u8{0x03} ** 64;

    var request1 = verify.Bip340VerifyRequest.init(&buffer);
    try request1.setFields(&pubkey, &msg_hash, &signature, &buffer);
    const bytes = request1.asBytes();

    var request2 = verify.Bip340VerifyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualSlices(u8, &pubkey, request2.pubkey);
    try testing.expectEqualSlices(u8, &msg_hash, request2.msg_hash);
    try testing.expectEqualSlices(u8, &signature, request2.signature);
}

test "ag:80:04 Bip340VerifyRequest: buffer too small" {
    var buffer: [100]u8 = undefined;

    var request = verify.Bip340VerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0xDD} ** 32;
    const msg_hash: [32]u8 = [_]u8{0xEE} ** 32;
    const signature: [64]u8 = [_]u8{0xFF} ** 64;

    try testing.expectError(error.BufferTooSmall, request.setFields(&pubkey, &msg_hash, &signature, &buffer));
}

test "ag:80:05 Bip340VerifyRequest: validate detects wrong type" {
    var buffer: [256]u8 = undefined;

    var request = verify.Bip340VerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0x11} ** 32;
    const msg_hash: [32]u8 = [_]u8{0x22} ** 32;
    const signature: [64]u8 = [_]u8{0x33} ** 64;

    try request.setFields(&pubkey, &msg_hash, &signature, &buffer);

    // Corrupt the message type
    buffer[4] = 99;

    try testing.expectError(error.WrongMessageType, request.validate());
}

// ============================================================================
// Bip340VerifyResponse Tests
// ============================================================================

test "ag:80:06 Bip340VerifyResponse: init and setValid true" {
    var buffer: [64]u8 = undefined;

    var response = verify.Bip340VerifyResponse.init(&buffer);
    response.setValid(true);

    const bytes = response.asBytes();
    try testing.expectEqual(@as(usize, 6), bytes.len); // 4 + 1 + 1

    try testing.expectEqual(@as(u8, verify.BASED_AGENT_BIP340_VERIFY_RESPONSE), bytes[4]);
    try testing.expectEqual(@as(u8, 1), bytes[5]);
}

test "ag:80:07 Bip340VerifyResponse: init and setValid false" {
    var buffer: [64]u8 = undefined;

    var response = verify.Bip340VerifyResponse.init(&buffer);
    response.setValid(false);

    const bytes = response.asBytes();
    try testing.expectEqual(@as(usize, 6), bytes.len);

    try testing.expectEqual(@as(u8, verify.BASED_AGENT_BIP340_VERIFY_RESPONSE), bytes[4]);
    try testing.expectEqual(@as(u8, 0), bytes[5]);
}

test "ag:80:08 Bip340VerifyResponse: validate" {
    var buffer: [64]u8 = undefined;

    var response = verify.Bip340VerifyResponse.init(&buffer);
    response.setValid(true);

    try response.validate();
}

test "ag:80:09 Bip340VerifyResponse: round-trip valid" {
    var buffer: [64]u8 = undefined;

    var response1 = verify.Bip340VerifyResponse.init(&buffer);
    response1.setValid(true);
    const bytes = response1.asBytes();

    var response2 = verify.Bip340VerifyResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqual(@as(u8, 1), response2.valid[0]);
}

test "ag:80:10 Bip340VerifyResponse: round-trip invalid" {
    var buffer: [64]u8 = undefined;

    var response1 = verify.Bip340VerifyResponse.init(&buffer);
    response1.setValid(false);
    const bytes = response1.asBytes();

    var response2 = verify.Bip340VerifyResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqual(@as(u8, 0), response2.valid[0]);
}

test "ag:80:11 Bip340VerifyResponse: validate detects wrong type" {
    var buffer: [64]u8 = undefined;

    var response = verify.Bip340VerifyResponse.init(&buffer);
    response.setValid(true);

    // Corrupt the message type
    buffer[4] = 99;

    try testing.expectError(error.WrongMessageType, response.validate());
}

// ============================================================================
// MinisignVerifyRequest Tests
// ============================================================================

test "ag:80:12 MinisignVerifyRequest: init and setFields" {
    var buffer: [2048]u8 = undefined;

    var request = verify.MinisignVerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0x11} ** 32;
    const blake2b: [64]u8 = [_]u8{0x22} ** 64;
    const sha256: [32]u8 = [_]u8{0x33} ** 32;
    const signature = "minisign_signature_base64_data";

    try request.setFields(&pubkey, &blake2b, &sha256, signature, &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 137);

    try testing.expectEqual(@as(u8, verify.BASED_AGENT_MINISIGN_VERIFY_REQUEST), bytes[4]);
    try testing.expectEqualSlices(u8, &pubkey, request.pubkey);
    try testing.expectEqualSlices(u8, &blake2b, request.blake2b_hash);
    try testing.expectEqualSlices(u8, &sha256, request.sha256_hash);
    try testing.expectEqualStrings(signature, request.signature);
}

test "ag:80:13 MinisignVerifyRequest: validate" {
    var buffer: [2048]u8 = undefined;

    var request = verify.MinisignVerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0xAA} ** 32;
    const blake2b: [64]u8 = [_]u8{0xBB} ** 64;
    const sha256: [32]u8 = [_]u8{0xCC} ** 32;
    const signature = "test_signature";

    try request.setFields(&pubkey, &blake2b, &sha256, signature, &buffer);

    try request.validate();
}

test "ag:80:14 MinisignVerifyRequest: round-trip" {
    var buffer: [2048]u8 = undefined;

    const pubkey: [32]u8 = [_]u8{0x01} ** 32;
    const blake2b: [64]u8 = [_]u8{0x02} ** 64;
    const sha256: [32]u8 = [_]u8{0x03} ** 32;
    const signature = "signature_data_to_verify";

    var request1 = verify.MinisignVerifyRequest.init(&buffer);
    try request1.setFields(&pubkey, &blake2b, &sha256, signature, &buffer);
    const bytes = request1.asBytes();

    var request2 = verify.MinisignVerifyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualSlices(u8, &pubkey, request2.pubkey);
    try testing.expectEqualSlices(u8, &blake2b, request2.blake2b_hash);
    try testing.expectEqualSlices(u8, &sha256, request2.sha256_hash);
    try testing.expectEqualStrings(signature, request2.signature);
}

test "ag:80:15 MinisignVerifyRequest: empty signature allowed" {
    var buffer: [2048]u8 = undefined;

    var request = verify.MinisignVerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0xDD} ** 32;
    const blake2b: [64]u8 = [_]u8{0xEE} ** 64;
    const sha256: [32]u8 = [_]u8{0xFF} ** 32;

    try request.setFields(&pubkey, &blake2b, &sha256, "", &buffer);

    try testing.expectEqual(@as(usize, 0), request.signature.len);
}

test "ag:80:16 MinisignVerifyRequest: long signature" {
    var buffer: [10000]u8 = undefined;

    var request = verify.MinisignVerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0x11} ** 32;
    const blake2b: [64]u8 = [_]u8{0x22} ** 64;
    const sha256: [32]u8 = [_]u8{0x33} ** 32;

    var long_sig: [1000]u8 = undefined;
    @memset(&long_sig, 'S');

    try request.setFields(&pubkey, &blake2b, &sha256, &long_sig, &buffer);

    try testing.expectEqual(@as(usize, 1000), request.signature.len);
}

test "ag:80:17 MinisignVerifyRequest: buffer too small" {
    var buffer: [100]u8 = undefined;

    var request = verify.MinisignVerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0x11} ** 32;
    const blake2b: [64]u8 = [_]u8{0x22} ** 64;
    const sha256: [32]u8 = [_]u8{0x33} ** 32;
    const signature = "some_signature_data";

    try testing.expectError(error.BufferTooSmall, request.setFields(&pubkey, &blake2b, &sha256, signature, &buffer));
}

test "ag:80:18 MinisignVerifyRequest: validate detects wrong type" {
    var buffer: [2048]u8 = undefined;

    var request = verify.MinisignVerifyRequest.init(&buffer);

    const pubkey: [32]u8 = [_]u8{0x11} ** 32;
    const blake2b: [64]u8 = [_]u8{0x22} ** 64;
    const sha256: [32]u8 = [_]u8{0x33} ** 32;

    try request.setFields(&pubkey, &blake2b, &sha256, "sig", &buffer);

    // Corrupt the message type
    buffer[4] = 99;

    try testing.expectError(error.WrongMessageType, request.validate());
}

// ============================================================================
// MinisignVerifyResponse Tests
// ============================================================================

test "ag:80:19 MinisignVerifyResponse: init and setResult valid" {
    var buffer: [2048]u8 = undefined;

    var response = verify.MinisignVerifyResponse.init(&buffer);
    try response.setResult(true, "trusted comment", &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 10);

    try testing.expectEqual(@as(u8, verify.BASED_AGENT_MINISIGN_VERIFY_RESPONSE), bytes[4]);
    try testing.expectEqual(@as(u8, 1), bytes[5]);
    try testing.expectEqualStrings("trusted comment", response.comment);
}

test "ag:80:20 MinisignVerifyResponse: init and setResult invalid" {
    var buffer: [2048]u8 = undefined;

    var response = verify.MinisignVerifyResponse.init(&buffer);
    try response.setResult(false, "verification failed", &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 10);

    try testing.expectEqual(@as(u8, verify.BASED_AGENT_MINISIGN_VERIFY_RESPONSE), bytes[4]);
    try testing.expectEqual(@as(u8, 0), bytes[5]);
    try testing.expectEqualStrings("verification failed", response.comment);
}

test "ag:80:21 MinisignVerifyResponse: empty comment" {
    var buffer: [2048]u8 = undefined;

    var response = verify.MinisignVerifyResponse.init(&buffer);
    try response.setResult(true, "", &buffer);

    try testing.expectEqual(@as(usize, 0), response.comment.len);
}

test "ag:80:22 MinisignVerifyResponse: validate" {
    var buffer: [2048]u8 = undefined;

    var response = verify.MinisignVerifyResponse.init(&buffer);
    try response.setResult(true, "test comment", &buffer);

    try response.validate();
}

test "ag:80:23 MinisignVerifyResponse: round-trip" {
    var buffer: [2048]u8 = undefined;

    const comment = "signature verified successfully";

    var response1 = verify.MinisignVerifyResponse.init(&buffer);
    try response1.setResult(true, comment, &buffer);
    const bytes = response1.asBytes();

    var response2 = verify.MinisignVerifyResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqual(@as(u8, 1), response2.valid[0]);
    try testing.expectEqualStrings(comment, response2.comment);
}

test "ag:80:24 MinisignVerifyResponse: long comment" {
    var buffer: [5000]u8 = undefined;

    var long_comment: [1000]u8 = undefined;
    @memset(&long_comment, 'C');

    var response = verify.MinisignVerifyResponse.init(&buffer);
    try response.setResult(true, &long_comment, &buffer);

    try testing.expectEqual(@as(usize, 1000), response.comment.len);
}

test "ag:80:25 MinisignVerifyResponse: comment too long fails" {
    var buffer: [5000]u8 = undefined;

    var too_long: [5000]u8 = undefined;
    @memset(&too_long, 'C');

    var response = verify.MinisignVerifyResponse.init(&buffer);

    try testing.expectError(error.CommentTooLong, response.setResult(true, &too_long, &buffer));
}

test "ag:80:26 MinisignVerifyResponse: buffer too small" {
    var buffer: [15]u8 = undefined;

    var response = verify.MinisignVerifyResponse.init(&buffer);

    try testing.expectError(error.BufferTooSmall, response.setResult(true, "long comment here", &buffer));
}

test "ag:80:27 MinisignVerifyResponse: validate detects wrong type" {
    var buffer: [2048]u8 = undefined;

    var response = verify.MinisignVerifyResponse.init(&buffer);
    try response.setResult(true, "comment", &buffer);

    // Corrupt the message type
    buffer[4] = 99;

    try testing.expectError(error.WrongMessageType, response.validate());
}
