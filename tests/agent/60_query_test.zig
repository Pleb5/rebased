// test/agent/60_query_test.zig - Query messages

const std = @import("std");
const testing = std.testing;
const based = @import("based");

const query = based.agent.messages.query;

// ============================================================================
// NpubRequest Tests
// ============================================================================

test "ag:60:01 NpubRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = query.NpubRequest.init(&buffer);
    try request.setName("testkey", &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, query.BASED_AGENT_NPUB_REQUEST), bytes[4]);
    try testing.expectEqualStrings("testkey", request.name);
}

test "ag:60:02 NpubRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = query.NpubRequest.init(&buffer);
    try request.setName("mykey", &buffer);

    try request.validate();
}

test "ag:60:03 NpubRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "testkey";

    var request1 = query.NpubRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = query.NpubRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

test "ag:60:04 NpubRequest: empty name fails" {
    var buffer: [256]u8 = undefined;

    var request = query.NpubRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName("", &buffer));
}

test "ag:60:05 NpubRequest: buffer too small" {
    var buffer: [10]u8 = undefined;

    var request = query.NpubRequest.init(&buffer);

    try testing.expectError(error.BufferTooSmall, request.setName("toolongname", &buffer));
}

// ============================================================================
// NpubResponse Tests
// ============================================================================

test "ag:60:06 NpubResponse: init and setString" {
    var buffer: [512]u8 = undefined;

    var response = query.NpubResponse.init(&buffer);
    try response.setString("npub1test", &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, query.BASED_AGENT_NPUB_RESPONSE), bytes[4]);
    try testing.expectEqualStrings("npub1test", response.string);
}

test "ag:60:07 NpubResponse: validate" {
    var buffer: [512]u8 = undefined;

    var response = query.NpubResponse.init(&buffer);
    try response.setString("npub1abc", &buffer);

    try response.validate();
}

test "ag:60:08 NpubResponse: round-trip" {
    var buffer: [512]u8 = undefined;

    const npub = "npub1xyz";

    var response1 = query.NpubResponse.init(&buffer);
    try response1.setString(npub, &buffer);
    const bytes = response1.asBytes();

    var response2 = query.NpubResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualStrings(npub, response2.string);
}

// ============================================================================
// SshPubkeyRequest Tests
// ============================================================================

test "ag:60:09 SshPubkeyRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = query.SshPubkeyRequest.init(&buffer);
    try request.setName("sshkey", &buffer);

    const bytes = request.asBytes();
    try testing.expectEqual(@as(u8, query.BASED_AGENT_SSH_PUBKEY_REQUEST), bytes[4]);
    try testing.expectEqualStrings("sshkey", request.name);
}

test "ag:60:10 SshPubkeyRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = query.SshPubkeyRequest.init(&buffer);
    try request.setName("key", &buffer);

    try request.validate();
}

test "ag:60:11 SshPubkeyRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "mysshkey";

    var request1 = query.SshPubkeyRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = query.SshPubkeyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

// ============================================================================
// SshPubkeyResponse Tests
// ============================================================================

test "ag:60:12 SshPubkeyResponse: init and setString" {
    var buffer: [512]u8 = undefined;

    var response = query.SshPubkeyResponse.init(&buffer);
    try response.setString("ssh-ed25519 AAAA...", &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, query.BASED_AGENT_SSH_PUBKEY_RESPONSE), bytes[4]);
    try testing.expectEqualStrings("ssh-ed25519 AAAA...", response.string);
}

test "ag:60:13 SshPubkeyResponse: validate" {
    var buffer: [512]u8 = undefined;

    var response = query.SshPubkeyResponse.init(&buffer);
    try response.setString("ssh-ed25519 key", &buffer);

    try response.validate();
}

test "ag:60:14 SshPubkeyResponse: round-trip" {
    var buffer: [512]u8 = undefined;

    const pubkey = "ssh-ed25519 pubkeydata";

    var response1 = query.SshPubkeyResponse.init(&buffer);
    try response1.setString(pubkey, &buffer);
    const bytes = response1.asBytes();

    var response2 = query.SshPubkeyResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualStrings(pubkey, response2.string);
}

// ============================================================================
// EmailRequest Tests
// ============================================================================

test "ag:60:15 EmailRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = query.EmailRequest.init(&buffer);
    try request.setName("emailkey", &buffer);

    const bytes = request.asBytes();
    try testing.expectEqual(@as(u8, query.BASED_AGENT_EMAIL_REQUEST), bytes[4]);
    try testing.expectEqualStrings("emailkey", request.name);
}

test "ag:60:16 EmailRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = query.EmailRequest.init(&buffer);
    try request.setName("key", &buffer);

    try request.validate();
}

test "ag:60:17 EmailRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "myemailkey";

    var request1 = query.EmailRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = query.EmailRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

// ============================================================================
// EmailResponse Tests
// ============================================================================

test "ag:60:18 EmailResponse: init and setString" {
    var buffer: [512]u8 = undefined;

    var response = query.EmailResponse.init(&buffer);
    try response.setString("test@example.com", &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, query.BASED_AGENT_EMAIL_RESPONSE), bytes[4]);
    try testing.expectEqualStrings("test@example.com", response.string);
}

test "ag:60:19 EmailResponse: validate" {
    var buffer: [512]u8 = undefined;

    var response = query.EmailResponse.init(&buffer);
    try response.setString("user@test.com", &buffer);

    try response.validate();
}

test "ag:60:20 EmailResponse: round-trip" {
    var buffer: [512]u8 = undefined;

    const email = "test@example.com";

    var response1 = query.EmailResponse.init(&buffer);
    try response1.setString(email, &buffer);
    const bytes = response1.asBytes();

    var response2 = query.EmailResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualStrings(email, response2.string);
}

// ============================================================================
// MinisignPubkeyRequest Tests
// ============================================================================

test "ag:60:21 MinisignPubkeyRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = query.MinisignPubkeyRequest.init(&buffer);
    try request.setName("minisignkey", &buffer);

    const bytes = request.asBytes();
    try testing.expectEqual(@as(u8, query.BASED_AGENT_MINISIGN_PUBKEY_REQUEST), bytes[4]);
    try testing.expectEqualStrings("minisignkey", request.name);
}

test "ag:60:22 MinisignPubkeyRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = query.MinisignPubkeyRequest.init(&buffer);
    try request.setName("key", &buffer);

    try request.validate();
}

test "ag:60:23 MinisignPubkeyRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "myminisignkey";

    var request1 = query.MinisignPubkeyRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = query.MinisignPubkeyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

// ============================================================================
// MinisignPubkeyResponse Tests
// ============================================================================

test "ag:60:24 MinisignPubkeyResponse: init and setString" {
    var buffer: [512]u8 = undefined;

    var response = query.MinisignPubkeyResponse.init(&buffer);
    try response.setString("minisign_pubkey_data", &buffer);

    const bytes = response.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, query.BASED_AGENT_MINISIGN_PUBKEY_RESPONSE), bytes[4]);
    try testing.expectEqualStrings("minisign_pubkey_data", response.string);
}

test "ag:60:25 MinisignPubkeyResponse: validate" {
    var buffer: [512]u8 = undefined;

    var response = query.MinisignPubkeyResponse.init(&buffer);
    try response.setString("pubkey", &buffer);

    try response.validate();
}

test "ag:60:26 MinisignPubkeyResponse: round-trip" {
    var buffer: [512]u8 = undefined;

    const pubkey = "minisign_key";

    var response1 = query.MinisignPubkeyResponse.init(&buffer);
    try response1.setString(pubkey, &buffer);
    const bytes = response1.asBytes();

    var response2 = query.MinisignPubkeyResponse.init(@constCast(bytes));
    try response2.validate();

    try testing.expectEqualStrings(pubkey, response2.string);
}

// ============================================================================
// NsecRequest Tests
// ============================================================================

test "ag:60:27 NsecRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = query.NsecRequest.init(&buffer);
    try request.setName("nseckey", &buffer);

    const bytes = request.asBytes();
    try testing.expectEqual(@as(u8, query.BASED_AGENT_NSEC_REQUEST), bytes[4]);
    try testing.expectEqualStrings("nseckey", request.name);
}

test "ag:60:28 NsecRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = query.NsecRequest.init(&buffer);
    try request.setName("key", &buffer);

    try request.validate();
}

test "ag:60:29 NsecRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "mynseckey";

    var request1 = query.NsecRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = query.NsecRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

// ============================================================================
// Response Tests - Common Patterns
// ============================================================================

test "ag:60:30 Response: empty string" {
    var buffer: [512]u8 = undefined;

    var response = query.EmailResponse.init(&buffer);
    try response.setString("", &buffer);

    try testing.expectEqual(@as(usize, 0), response.string.len);
}

test "ag:60:31 Response: long string" {
    var buffer: [2048]u8 = undefined;

    var long_str: [1000]u8 = undefined;
    @memset(&long_str, 'x');

    var response = query.NpubResponse.init(&buffer);
    try response.setString(&long_str, &buffer);

    try testing.expectEqual(@as(usize, 1000), response.string.len);
}

test "ag:60:32 Response: buffer too small" {
    var buffer: [20]u8 = undefined;

    var response = query.NpubResponse.init(&buffer);

    try testing.expectError(error.BufferTooSmall, response.setString("toolongstring", &buffer));
}
