// test/agent/50_mgmt_test.zig - Management messages (GENERATE_KEY, SET_EMAIL, etc.)

const std = @import("std");
const testing = std.testing;
const based = @import("based");

const util = based.agent.util;
const mgmt = based.agent.messages.mgmt;

// ============================================================================
// GenerateKeyRequest Tests
// ============================================================================

test "ag:50:01 GenerateKeyRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.GenerateKeyRequest.init(&buffer);
    try request.setName("newkey", &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, mgmt.BASED_AGENT_GENERATE_KEY), bytes[4]);
    try testing.expectEqualStrings("newkey", request.name);
}

test "ag:50:02 GenerateKeyRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.GenerateKeyRequest.init(&buffer);
    try request.setName("testkey", &buffer);

    try request.validate();
}

test "ag:50:03 GenerateKeyRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "genkey";
    var request1 = mgmt.GenerateKeyRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = mgmt.GenerateKeyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

test "ag:50:04 GenerateKeyRequest: empty name fails" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.GenerateKeyRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName("", &buffer));
}

test "ag:50:05 GenerateKeyRequest: name too long fails" {
    var buffer: [512]u8 = undefined;

    var long_name: [300]u8 = undefined;
    @memset(&long_name, 'x');

    var request = mgmt.GenerateKeyRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName(&long_name, &buffer));
}

// ============================================================================
// SetEmailRequest Tests
// ============================================================================

test "ag:50:06 SetEmailRequest: init and setNameAndEmail" {
    var buffer: [512]u8 = undefined;

    var request = mgmt.SetEmailRequest.init(&buffer);
    try request.setNameAndEmail("testkey", "test@example.com", &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 13);

    try testing.expectEqual(@as(u8, mgmt.BASED_AGENT_SET_EMAIL), bytes[4]);
    try testing.expectEqualStrings("testkey", request.name);
    try testing.expectEqualStrings("test@example.com", request.email);
}

test "ag:50:07 SetEmailRequest: validate" {
    var buffer: [512]u8 = undefined;

    var request = mgmt.SetEmailRequest.init(&buffer);
    try request.setNameAndEmail("key", "email@test.org", &buffer);

    try request.validate();
}

test "ag:50:08 SetEmailRequest: round-trip" {
    var buffer: [512]u8 = undefined;

    const name = "mykey";
    const email = "user@domain.com";

    var request1 = mgmt.SetEmailRequest.init(&buffer);
    try request1.setNameAndEmail(name, email, &buffer);
    const bytes = request1.asBytes();

    var request2 = mgmt.SetEmailRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
    try testing.expectEqualStrings(email, request2.email);
}

test "ag:50:09 SetEmailRequest: empty name fails" {
    var buffer: [512]u8 = undefined;

    var request = mgmt.SetEmailRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setNameAndEmail("", "test@test.com", &buffer));
}

test "ag:50:10 SetEmailRequest: empty email fails" {
    var buffer: [512]u8 = undefined;

    var request = mgmt.SetEmailRequest.init(&buffer);

    try testing.expectError(error.EmailInvalid, request.setNameAndEmail("key", "", &buffer));
}

test "ag:50:11 SetEmailRequest: email too long fails" {
    var buffer: [1024]u8 = undefined;

    var long_email: [300]u8 = undefined;
    @memset(&long_email, 'x');

    var request = mgmt.SetEmailRequest.init(&buffer);

    try testing.expectError(error.EmailInvalid, request.setNameAndEmail("key", &long_email, &buffer));
}

test "ag:50:12 SetEmailRequest: buffer too small" {
    var buffer: [30]u8 = undefined;

    var request = mgmt.SetEmailRequest.init(&buffer);

    try testing.expectError(error.BufferTooSmall, request.setNameAndEmail("longkeyname", "email@example.com", &buffer));
}

// ============================================================================
// AddKeyRequest Tests
// ============================================================================

test "ag:50:13 AddKeyRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.AddKeyRequest.init(&buffer);
    try request.setName("importkey", &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, mgmt.BASED_AGENT_ADD_KEY), bytes[4]);
    try testing.expectEqualStrings("importkey", request.name);
}

test "ag:50:14 AddKeyRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.AddKeyRequest.init(&buffer);
    try request.setName("nseckey", &buffer);

    try request.validate();
}

test "ag:50:15 AddKeyRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "imported";
    var request1 = mgmt.AddKeyRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = mgmt.AddKeyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

test "ag:50:16 AddKeyRequest: empty name fails" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.AddKeyRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName("", &buffer));
}

test "ag:50:17 AddKeyRequest: name too long fails" {
    var buffer: [512]u8 = undefined;

    var long_name: [300]u8 = undefined;
    @memset(&long_name, 'x');

    var request = mgmt.AddKeyRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName(&long_name, &buffer));
}

// ============================================================================
// DeleteKeyRequest Tests
// ============================================================================

test "ag:50:18 DeleteKeyRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.DeleteKeyRequest.init(&buffer);
    try request.setName("oldkey", &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, mgmt.BASED_AGENT_DELETE_KEY), bytes[4]);
    try testing.expectEqualStrings("oldkey", request.name);
}

test "ag:50:19 DeleteKeyRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.DeleteKeyRequest.init(&buffer);
    try request.setName("removeme", &buffer);

    try request.validate();
}

test "ag:50:20 DeleteKeyRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "todelete";
    var request1 = mgmt.DeleteKeyRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = mgmt.DeleteKeyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

test "ag:50:21 DeleteKeyRequest: empty name fails" {
    var buffer: [256]u8 = undefined;

    var request = mgmt.DeleteKeyRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName("", &buffer));
}

test "ag:50:22 DeleteKeyRequest: name too long fails" {
    var buffer: [512]u8 = undefined;

    var long_name: [300]u8 = undefined;
    @memset(&long_name, 'x');

    var request = mgmt.DeleteKeyRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName(&long_name, &buffer));
}

test "ag:50:23 DeleteKeyRequest: buffer too small" {
    var buffer: [10]u8 = undefined;

    var request = mgmt.DeleteKeyRequest.init(&buffer);

    try testing.expectError(error.BufferTooSmall, request.setName("toolongname", &buffer));
}
