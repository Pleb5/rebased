// Test Suite for Bech32

const std = @import("std");
const testing = std.testing;
const crypto = std.crypto;
const mem = std.mem;
const fs = std.fs;
const based = @import("based");
const Bech32 = based.Bech32;

// Official NIP-19 Test Vectors
// Source: https://github.com/nostr-protocol/nips/blob/master/19.md
const Bech32TestVector = struct {
    hrp: []const u8,
    data: []const u8, // hex encoded
    expected: []const u8,
    comment: []const u8,
};

const bech32_test_vectors = [_]Bech32TestVector{
    // Official NIP-19 test vector for npub
    .{
        .hrp = "npub",
        .data = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",
        .expected = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6",
        .comment = "Official NIP-19 npub test vector",
    },
    // Official NIP-19 test vector for nsec
    .{
        .hrp = "nsec",
        .data = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa",
        .expected = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5",
        .comment = "Official NIP-19 nsec test vector",
    },
};

test "cr:bech:01 bech32 NIP-19 official test vectors" {
    for (bech32_test_vectors) |vector| {
        var data: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&data, vector.data);

        var out: [100]u8 = undefined;
        const result = try Bech32.encode(vector.hrp, &data, &out);

        // Test encoding matches expected
        try testing.expectEqualStrings(vector.expected, result);

        // Test round trip decoding
        var decoded_buf: [64]u8 = undefined;
        const decoded = try Bech32.decode(result, &decoded_buf);

        try testing.expectEqualStrings(vector.hrp, decoded.hrp);
        try testing.expectEqualSlices(u8, &data, decoded.data);
    }
}

test "cr:bech:02 bech32 round trip with random data" {
    // Additional round-trip test with various data patterns
    // This validates that encode->decode is bijective for arbitrary inputs
    const test_cases = [_]struct {
        pattern: [32]u8,
        description: []const u8,
    }{
        .{ .pattern = [_]u8{0x00} ** 32, .description = "all zeros" },
        .{ .pattern = [_]u8{0xFF} ** 32, .description = "all ones" },
        .{ .pattern = [_]u8{0x01} ** 32, .description = "all 0x01" },
        .{ .pattern = [_]u8{0xAA} ** 32, .description = "alternating 10101010" },
        .{ .pattern = [_]u8{0x55} ** 32, .description = "alternating 01010101" },
    };

    for (test_cases) |tc| {
        // Test npub encoding
        var encoded_npub: [100]u8 = undefined;
        const npub = try Bech32.encode("npub", &tc.pattern, &encoded_npub);
        try testing.expect(mem.startsWith(u8, npub, "npub1"));

        var decoded_npub: [64]u8 = undefined;
        const result_npub = try Bech32.decode(npub, &decoded_npub);
        try testing.expectEqualStrings("npub", result_npub.hrp);
        try testing.expectEqualSlices(u8, &tc.pattern, result_npub.data);

        // Test nsec encoding
        var encoded_nsec: [100]u8 = undefined;
        const nsec = try Bech32.encode("nsec", &tc.pattern, &encoded_nsec);
        try testing.expect(mem.startsWith(u8, nsec, "nsec1"));

        var decoded_nsec: [64]u8 = undefined;
        const result_nsec = try Bech32.decode(nsec, &decoded_nsec);
        try testing.expectEqualStrings("nsec", result_nsec.hrp);
        try testing.expectEqualSlices(u8, &tc.pattern, result_nsec.data);
    }
}

test "cr:bech:03 bech32 incremental round trip" {
    // Test with incrementing byte pattern
    var original: [32]u8 = undefined;
    for (0..32) |i| {
        original[i] = @intCast(i + 1);
    }

    var encoded_buf: [100]u8 = undefined;
    const encoded = try Bech32.encode("nsec", &original, &encoded_buf);

    try testing.expect(mem.startsWith(u8, encoded, "nsec1"));

    var decoded_buf: [64]u8 = undefined;
    const result = try Bech32.decode(encoded, &decoded_buf);

    try testing.expectEqualStrings("nsec", result.hrp);
    try testing.expectEqual(@as(usize, 32), result.data.len);
    try testing.expectEqualSlices(u8, &original, result.data);
}
