// test/agent/40_control_test.zig - Control messages (LOAD_KEY, UNLOAD_KEY, etc.)

const std = @import("std");
const testing = std.testing;
const based = @import("based");

const util = based.agent.util;
const control = based.agent.messages.control;

// ============================================================================
// LoadKeyRequest Tests
// ============================================================================

test "ag:40:01 LoadKeyRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = control.LoadKeyRequest.init(&buffer);
    try request.setName("testkey", &buffer);

    const bytes = request.asBytes();
    try testing.expect(bytes.len > 9);

    try testing.expectEqual(@as(u8, control.BASED_AGENT_LOAD_KEY), bytes[4]);
    try testing.expectEqualStrings("testkey", request.name);
}

test "ag:40:02 LoadKeyRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = control.LoadKeyRequest.init(&buffer);
    try request.setName("mykey", &buffer);

    try request.validate();
}

test "ag:40:03 LoadKeyRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "testkey";
    var request1 = control.LoadKeyRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = control.LoadKeyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

test "ag:40:04 LoadKeyRequest: empty name fails" {
    var buffer: [256]u8 = undefined;

    var request = control.LoadKeyRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName("", &buffer));
}

test "ag:40:05 LoadKeyRequest: name too long fails" {
    var buffer: [512]u8 = undefined;

    var long_name: [300]u8 = undefined;
    @memset(&long_name, 'x');

    var request = control.LoadKeyRequest.init(&buffer);

    try testing.expectError(error.NameInvalid, request.setName(&long_name, &buffer));
}

test "ag:40:06 LoadKeyRequest: buffer too small" {
    var buffer: [10]u8 = undefined;

    var request = control.LoadKeyRequest.init(&buffer);

    try testing.expectError(error.BufferTooSmall, request.setName("longkeyname", &buffer));
}

// ============================================================================
// UnloadKeyRequest Tests
// ============================================================================

test "ag:40:07 UnloadKeyRequest: init and setName" {
    var buffer: [256]u8 = undefined;

    var request = control.UnloadKeyRequest.init(&buffer);
    try request.setName("testkey", &buffer);

    const bytes = request.asBytes();
    try testing.expectEqual(@as(u8, control.BASED_AGENT_UNLOAD_KEY), bytes[4]);
    try testing.expectEqualStrings("testkey", request.name);
}

test "ag:40:08 UnloadKeyRequest: validate" {
    var buffer: [256]u8 = undefined;

    var request = control.UnloadKeyRequest.init(&buffer);
    try request.setName("mykey", &buffer);

    try request.validate();
}

test "ag:40:09 UnloadKeyRequest: round-trip" {
    var buffer: [256]u8 = undefined;

    const name = "unloadme";
    var request1 = control.UnloadKeyRequest.init(&buffer);
    try request1.setName(name, &buffer);
    const bytes = request1.asBytes();

    var request2 = control.UnloadKeyRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualStrings(name, request2.name);
}

// ============================================================================
// UnloadAllRequest Tests
// ============================================================================

test "ag:40:10 UnloadAllRequest: init and set" {
    var buffer: [64]u8 = undefined;

    var request = control.UnloadAllRequest.init(&buffer);
    request.set();

    const bytes = request.asBytes();
    try testing.expectEqual(@as(usize, 5), bytes.len);
    try testing.expectEqual(@as(u8, control.BASED_AGENT_UNLOAD_ALL), bytes[4]);
}

test "ag:40:11 UnloadAllRequest: validate" {
    var buffer: [64]u8 = undefined;

    var request = control.UnloadAllRequest.init(&buffer);
    request.set();

    try request.validate();
}

test "ag:40:12 UnloadAllRequest: round-trip" {
    var buffer: [64]u8 = undefined;

    var request1 = control.UnloadAllRequest.init(&buffer);
    request1.set();
    const bytes = request1.asBytes();

    var request2 = control.UnloadAllRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualSlices(u8, bytes, request2.asBytes());
}

// ============================================================================
// ListKeysRequest Tests
// ============================================================================

test "ag:40:13 ListKeysRequest: init and set" {
    var buffer: [64]u8 = undefined;

    var request = control.ListKeysRequest.init(&buffer);
    request.set();

    const bytes = request.asBytes();
    try testing.expectEqual(@as(usize, 5), bytes.len);
    try testing.expectEqual(@as(u8, control.BASED_AGENT_LIST_KEYS_REQUEST), bytes[4]);
}

test "ag:40:14 ListKeysRequest: validate" {
    var buffer: [64]u8 = undefined;

    var request = control.ListKeysRequest.init(&buffer);
    request.set();

    try request.validate();
}

test "ag:40:15 ListKeysRequest: round-trip" {
    var buffer: [64]u8 = undefined;

    var request1 = control.ListKeysRequest.init(&buffer);
    request1.set();
    const bytes = request1.asBytes();

    var request2 = control.ListKeysRequest.init(@constCast(bytes));
    try request2.validate();

    try testing.expectEqualSlices(u8, bytes, request2.asBytes());
}

// ============================================================================
// ListKeysResponse Tests
// ============================================================================

test "ag:40:16 ListKeysResponse: init empty" {
    var buffer: [2048]u8 = undefined;

    var response = control.ListKeysResponse.init(&buffer);
    const bytes = response.asBytes();

    try testing.expectEqual(@as(u8, control.BASED_AGENT_LIST_KEYS_RESPONSE), bytes[4]);

    const count = std.mem.readInt(u32, bytes[5..9], .big);
    try testing.expectEqual(@as(u32, 0), count);
}

test "ag:40:17 ListKeysResponse: addEntry single key" {
    var buffer: [2048]u8 = undefined;

    var response = control.ListKeysResponse.init(&buffer);
    try response.addEntry("testkey", true, &buffer);

    const bytes = response.asBytes();
    const count = std.mem.readInt(u32, bytes[5..9], .big);
    try testing.expectEqual(@as(u32, 1), count);

    // Parse first entry: [name_len][name][loaded]
    var pos: usize = 9;
    const name_len = std.mem.readInt(u32, bytes[pos..][0..4], .big);
    pos += 4;

    try testing.expectEqual(@as(u32, 7), name_len);
    const name = bytes[pos .. pos + name_len];
    try testing.expectEqualStrings("testkey", name);
    pos += name_len;

    const loaded = bytes[pos];
    try testing.expectEqual(@as(u8, 1), loaded);
}

test "ag:40:18 ListKeysResponse: addEntry multiple keys" {
    var buffer: [2048]u8 = undefined;

    var response = control.ListKeysResponse.init(&buffer);
    try response.addEntry("key1", true, &buffer);
    try response.addEntry("key2", false, &buffer);
    try response.addEntry("key3", true, &buffer);

    const bytes = response.asBytes();
    const count = std.mem.readInt(u32, bytes[5..9], .big);
    try testing.expectEqual(@as(u32, 3), count);
}

test "ag:40:19 ListKeysResponse: addEntry with long name" {
    var buffer: [2048]u8 = undefined;

    var long_name: [200]u8 = undefined;
    @memset(&long_name, 'x');

    var response = control.ListKeysResponse.init(&buffer);
    try response.addEntry(&long_name, false, &buffer);

    const count = std.mem.readInt(u32, buffer[5..9], .big);
    try testing.expectEqual(@as(u32, 1), count);
}

test "ag:40:20 ListKeysResponse: addEntry name too long fails" {
    var buffer: [2048]u8 = undefined;

    var too_long: [300]u8 = undefined;
    @memset(&too_long, 'x');

    var response = control.ListKeysResponse.init(&buffer);

    try testing.expectError(error.NameTooLong, response.addEntry(&too_long, false, &buffer));
}

test "ag:40:21 ListKeysResponse: validate" {
    var buffer: [2048]u8 = undefined;

    var response = control.ListKeysResponse.init(&buffer);
    try response.addEntry("key1", true, &buffer);

    try response.validate();
}

test "ag:40:22 ListKeysResponse: round-trip empty" {
    var buffer: [2048]u8 = undefined;

    var response1 = control.ListKeysResponse.init(&buffer);
    const bytes = response1.asBytes();

    var response2 = control.ListKeysResponse.init(@constCast(bytes));
    try response2.validate();

    const count = std.mem.readInt(u32, response2.count[0..4], .big);
    try testing.expectEqual(@as(u32, 0), count);
}

test "ag:40:23 ListKeysResponse: round-trip with entries" {
    var buffer: [2048]u8 = undefined;

    var response1 = control.ListKeysResponse.init(&buffer);
    try response1.addEntry("key1", true, &buffer);
    try response1.addEntry("key2", false, &buffer);
    const bytes = response1.asBytes();

    var response2 = control.ListKeysResponse.init(@constCast(bytes));
    try response2.validate();

    const count = std.mem.readInt(u32, response2.count[0..4], .big);
    try testing.expectEqual(@as(u32, 2), count);

    // Verify we can read the entries back
    var pos: usize = 9;

    // First entry
    const name1_len = std.mem.readInt(u32, bytes[pos..][0..4], .big);
    pos += 4;
    const name1 = bytes[pos .. pos + name1_len];
    try testing.expectEqualStrings("key1", name1);
    pos += name1_len;
    const loaded1 = bytes[pos];
    try testing.expectEqual(@as(u8, 1), loaded1);
    pos += 1;

    // Second entry
    const name2_len = std.mem.readInt(u32, bytes[pos..][0..4], .big);
    pos += 4;
    const name2 = bytes[pos .. pos + name2_len];
    try testing.expectEqualStrings("key2", name2);
    pos += name2_len;
    const loaded2 = bytes[pos];
    try testing.expectEqual(@as(u8, 0), loaded2);
}

test "ag:40:24 ListKeysResponse: init existing message preserves entries_end" {
    var buffer: [2048]u8 = undefined;

    // Create a response with entries
    var response1 = control.ListKeysResponse.init(&buffer);
    try response1.addEntry("alpha", true, &buffer);
    try response1.addEntry("beta", false, &buffer);
    const original_entries_end = response1.entries_end;

    // Re-init from the same buffer (simulating parsing an existing message)
    const response2 = control.ListKeysResponse.init(&buffer);

    // The entries_end should be correctly calculated
    try testing.expectEqual(original_entries_end, response2.entries_end);
}

test "ag:40:25 ListKeysResponse: adding to existing message doesn't overwrite" {
    var buffer: [2048]u8 = undefined;

    // Create initial response with 2 entries
    var response1 = control.ListKeysResponse.init(&buffer);
    try response1.addEntry("first", true, &buffer);
    try response1.addEntry("second", false, &buffer);

    // Re-init from same buffer (as if we received/parsed this message)
    var response2 = control.ListKeysResponse.init(&buffer);

    // Add a third entry - this should append, not overwrite
    try response2.addEntry("third", true, &buffer);

    // Verify all 3 entries exist
    const count = std.mem.readInt(u32, buffer[5..9], .big);
    try testing.expectEqual(@as(u32, 3), count);

    // Verify we can read all entries correctly
    var iter = response2.keyIterator();

    const key1 = iter.next();
    try testing.expect(key1 != null);
    try testing.expectEqualStrings("first", key1.?);

    const key2 = iter.next();
    try testing.expect(key2 != null);
    try testing.expectEqualStrings("second", key2.?);

    const key3 = iter.next();
    try testing.expect(key3 != null);
    try testing.expectEqualStrings("third", key3.?);

    try testing.expectEqual(@as(?[]const u8, null), iter.next());
}

test "ag:40:26 ListKeysResponse: entries_end calculation with variable length names" {
    var buffer: [2048]u8 = undefined;

    // Create entries with very different name lengths
    var response1 = control.ListKeysResponse.init(&buffer);
    try response1.addEntry("a", true, &buffer); // 1 char
    try response1.addEntry("medium_name", false, &buffer); // 11 chars
    try response1.addEntry("x", true, &buffer); // 1 char

    const expected_end = 9 + // header
        (4 + 1 + 1) + // first entry: len + "a" + loaded
        (4 + 11 + 1) + // second entry: len + "medium_name" + loaded
        (4 + 1 + 1); // third entry: len + "x" + loaded

    try testing.expectEqual(expected_end, response1.entries_end);

    // Re-init and verify entries_end is correctly calculated
    const response2 = control.ListKeysResponse.init(&buffer);
    try testing.expectEqual(expected_end, response2.entries_end);
}

test "ag:40:27 ListKeysResponse: keyIterator with existing message" {
    var buffer: [2048]u8 = undefined;

    // Create a message
    var response1 = control.ListKeysResponse.init(&buffer);
    try response1.addEntry("apple", true, &buffer);
    try response1.addEntry("banana", false, &buffer);
    try response1.addEntry("cherry", true, &buffer);

    // Parse it as if it came from elsewhere
    const bytes = response1.asBytes();
    var response2 = control.ListKeysResponse.init(@constCast(bytes));

    // Iterate and verify all keys
    var iter = response2.keyIterator();

    const k1 = iter.next();
    try testing.expect(k1 != null);
    try testing.expectEqualStrings("apple", k1.?);

    const k2 = iter.next();
    try testing.expect(k2 != null);
    try testing.expectEqualStrings("banana", k2.?);

    const k3 = iter.next();
    try testing.expect(k3 != null);
    try testing.expectEqualStrings("cherry", k3.?);

    try testing.expectEqual(@as(?[]const u8, null), iter.next());
}

test "ag:40:28 ListKeysResponse: empty message re-init" {
    var buffer: [2048]u8 = undefined;

    // Create empty response
    const response1 = control.ListKeysResponse.init(&buffer);
    try testing.expectEqual(@as(usize, 9), response1.entries_end);

    // Re-init from same buffer
    var response2 = control.ListKeysResponse.init(&buffer);
    try testing.expectEqual(@as(usize, 9), response2.entries_end);

    // Should be able to add to it
    try response2.addEntry("newkey", false, &buffer);

    const count = std.mem.readInt(u32, buffer[5..9], .big);
    try testing.expectEqual(@as(u32, 1), count);
}

test "ag:40:29 ListKeysResponse: keyIterator bounds checking" {
    var buffer: [2048]u8 = undefined;

    var response = control.ListKeysResponse.init(&buffer);
    try response.addEntry("test", true, &buffer);

    var iter = response.keyIterator();

    // Should get one key
    try testing.expect(iter.next() != null);

    // Should safely return null when exhausted
    try testing.expectEqual(@as(?[]const u8, null), iter.next());
    try testing.expectEqual(@as(?[]const u8, null), iter.next());
}

test "ag:40:30 ListKeysResponse: asBytes length accuracy after re-init" {
    var buffer: [2048]u8 = undefined;

    // Create message with entries
    var response1 = control.ListKeysResponse.init(&buffer);
    try response1.addEntry("key1", true, &buffer);
    try response1.addEntry("key2", false, &buffer);
    const bytes1 = response1.asBytes();
    const len1 = bytes1.len;

    // Re-init and verify byte length is the same
    var response2 = control.ListKeysResponse.init(&buffer);
    const bytes2 = response2.asBytes();
    const len2 = bytes2.len;

    try testing.expectEqual(len1, len2);

    // Verify the actual length field is correct
    const msg_len = std.mem.readInt(u32, bytes2[0..4], .big);
    try testing.expectEqual(@as(u32, @intCast(len2 - 4)), msg_len);
}
