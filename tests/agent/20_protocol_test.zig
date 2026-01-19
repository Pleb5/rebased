// test/agent/20_protocol_test.zig - Protocol messages (SUCCESS, ERROR, TTY_UPDATE)

const std = @import("std");
const testing = std.testing;
const based = @import("based");

const util = based.agent.util;
const protocol = based.agent.messages.protocol;

// ============================================================================
// SuccessResponse Tests
// ============================================================================

test "ag:20:01 SuccessResponse: init and set" {
    var buffer: [64]u8 = undefined;

    var response = protocol.SuccessResponse.init(&buffer);
    response.set();

    // Check wire format: [length=1][type=6]
    const bytes = response.asBytes();
    try testing.expectEqual(@as(usize, 5), bytes.len);

    const length = std.mem.readInt(u32, bytes[0..4], .big);
    try testing.expectEqual(@as(u32, 1), length);
    try testing.expectEqual(@as(u8, protocol.SSH_AGENT_SUCCESS), bytes[4]);
}

test "ag:20:02 SuccessResponse: validate" {
    var buffer: [64]u8 = undefined;

    var response = protocol.SuccessResponse.init(&buffer);
    response.set();

    try response.validate();
}

test "ag:20:03 SuccessResponse: round-trip" {
    var buffer: [64]u8 = undefined;

    // Create and set
    var response1 = protocol.SuccessResponse.init(&buffer);
    response1.set();
    const bytes = response1.asBytes();

    // Parse back
    var response2 = protocol.SuccessResponse.init(@constCast(bytes));
    try response2.validate();

    // Should still produce same bytes
    try testing.expectEqualSlices(u8, bytes, response2.asBytes());
}

// ============================================================================
// ErrorResponse Tests
// ============================================================================

test "ag:20:04 ErrorResponse: init and setError" {
    var buffer: [256]u8 = undefined;

    var response = protocol.ErrorResponse.init(&buffer);
    try response.setError(.key_not_found, "Key 'test' not found", &buffer);

    // Check basic structure
    const bytes = response.asBytes();
    try testing.expect(bytes.len > 13); // At least header + empty message

    _ = std.mem.readInt(u32, bytes[0..4], .big);
    try testing.expectEqual(@as(u8, protocol.SSH_AGENT_ERROR), bytes[4]);

    const error_code = std.mem.readInt(u32, bytes[5..9], .big);
    try testing.expectEqual(@as(u32, @intFromEnum(util.ErrorCode.key_not_found)), error_code);
}

test "ag:20:05 ErrorResponse: message content" {
    var buffer: [256]u8 = undefined;

    var response = protocol.ErrorResponse.init(&buffer);
    const msg = "Test error message";
    try response.setError(.io_error, msg, &buffer);

    // Verify message field is set correctly
    try testing.expectEqualStrings(msg, response.message);
}

test "ag:20:06 ErrorResponse: validate" {
    var buffer: [256]u8 = undefined;

    var response = protocol.ErrorResponse.init(&buffer);
    try response.setError(.decryption_failed, "Bad PIN", &buffer);

    try response.validate();
}

test "ag:20:07 ErrorResponse: toZigError" {
    var buffer: [256]u8 = undefined;

    var response = protocol.ErrorResponse.init(&buffer);
    try response.setError(.key_not_found, "Not found", &buffer);

    const err = response.toZigError();
    try testing.expectEqual(error.KeyNotFound, err);
}

test "ag:20:08 ErrorResponse: round-trip" {
    var buffer: [256]u8 = undefined;

    // Create and set
    var response1 = protocol.ErrorResponse.init(&buffer);
    try response1.setError(.pin_incorrect, "Wrong PIN", &buffer);
    const bytes = response1.asBytes();

    // Parse back
    var response2 = protocol.ErrorResponse.init(@constCast(bytes));
    try response2.validate();

    // Verify fields match
    try testing.expectEqualStrings("Wrong PIN", response2.message);

    const code_val1 = std.mem.readInt(u32, response1.error_code[0..4], .big);
    const code_val2 = std.mem.readInt(u32, response2.error_code[0..4], .big);
    try testing.expectEqual(code_val1, code_val2);
}

test "ag:20:09 ErrorResponse: empty message" {
    var buffer: [256]u8 = undefined;

    var response = protocol.ErrorResponse.init(&buffer);
    try response.setError(.unknown_error, "", &buffer);

    try response.validate();
    try testing.expectEqual(@as(usize, 0), response.message.len);
}

test "ag:20:10 ErrorResponse: long message" {
    var buffer: [5000]u8 = undefined;

    var long_msg: [1000]u8 = undefined;
    @memset(&long_msg, 'A');

    var response = protocol.ErrorResponse.init(&buffer);
    try response.setError(.io_error, &long_msg, &buffer);

    try response.validate();
    try testing.expectEqual(@as(usize, 1000), response.message.len);
}

// ============================================================================
// TtyUpdateRequest Tests
// ============================================================================

test "ag:20:11 TtyUpdateRequest: init and setTtyPath" {
    var buffer: [256]u8 = undefined;

    var request = protocol.TtyUpdateRequest.init(&buffer);
    try request.setTtyPath("/dev/pts/0", &buffer);

    // Check structure
    const bytes = request.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, protocol.BASED_AGENT_TTY_UPDATE), bytes[4]);

    // Verify path is set
    try testing.expectEqualStrings("/dev/pts/0", request.tty_path);
}

test "ag:20:12 TtyUpdateRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = protocol.TtyUpdateRequest.init(&buffer);
    try request.setTtyPath("/dev/tty", &buffer);

    try request.validate();
}

test "ag:20:13 TtyUpdateRequest: validate fails on wrong type" {
    var buffer: [256]u8 = undefined;

    var request = protocol.TtyUpdateRequest.init(&buffer);
    try request.setTtyPath("/dev/tty", &buffer);

    // Corrupt the message type
    buffer[4] = 99;

    try testing.expectError(error.WrongMessageType, request.validate());
}

test "ag:20:14 TtyUpdateRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const path = "/dev/pts/42";

    // Create and set
    var request1 = protocol.TtyUpdateRequest.init(&buffer);
    try request1.setTtyPath(path, &buffer);
    const bytes = request1.asBytes();

    // Parse back
    var request2 = protocol.TtyUpdateRequest.init(@constCast(bytes));
    try request2.validate();

    // Verify path matches
    try testing.expectEqualStrings(path, request2.tty_path);
}

test "ag:20:15 TtyUpdateRequest: empty path fails" {
    var buffer: [256]u8 = undefined;

    var request = protocol.TtyUpdateRequest.init(&buffer);

    try testing.expectError(error.InvalidPath, request.setTtyPath("", &buffer));
}

test "ag:20:16 TtyUpdateRequest: long path" {
    var buffer: [5000]u8 = undefined;

    var long_path: [4000]u8 = undefined;
    @memset(&long_path, 'x');
    long_path[0] = '/';

    var request = protocol.TtyUpdateRequest.init(&buffer);
    try request.setTtyPath(&long_path, &buffer);

    try request.validate();
    try testing.expectEqual(@as(usize, 4000), request.tty_path.len);
}

test "ag:20:17 TtyUpdateRequest: buffer too small" {
    var buffer: [15]u8 = undefined;

    var request = protocol.TtyUpdateRequest.init(&buffer);

    try testing.expectError(error.BufferTooSmall, request.setTtyPath("/dev/pts/0", &buffer));
}
