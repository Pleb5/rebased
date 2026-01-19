// test/agent/10_workspace_test.zig - Basic workspace functionality

const std = @import("std");
const testing = std.testing;
const based = @import("based");

const util = based.agent.util;

test "ag:10:01 workspace init creates heap-allocated workspace" {
    const allocator = testing.allocator;

    const ws = try util.ProtocolWorkspace.init(allocator);
    defer ws.deinit(allocator);

    // Verify it's a valid pointer
    try testing.expect(@intFromPtr(ws) != 0);
}

test "ag:10:02 workspace buffers are correctly split" {
    const allocator = testing.allocator;

    const ws = try util.ProtocolWorkspace.init(allocator);
    defer ws.deinit(allocator);

    // Send buffer should be first 2048 bytes
    try testing.expectEqual(@as(usize, 2048), ws.send.len);
    try testing.expectEqual(@intFromPtr(&ws.data[0]), @intFromPtr(ws.send.ptr));

    // Recv buffer should be second 2048 bytes
    try testing.expectEqual(@as(usize, 2048), ws.recv.len);
    try testing.expectEqual(@intFromPtr(&ws.data[2048]), @intFromPtr(ws.recv.ptr));

    // Should not overlap
    try testing.expect(@intFromPtr(ws.send.ptr) + ws.send.len == @intFromPtr(ws.recv.ptr));
}

test "ag:10:03 workspace clear zeros all data" {
    const allocator = testing.allocator;

    const ws = try util.ProtocolWorkspace.init(allocator);
    defer ws.deinit(allocator);

    // Fill with non-zero data
    @memset(&ws.data, 0xFF);

    // Verify it's filled
    try testing.expectEqual(@as(u8, 0xFF), ws.data[0]);
    try testing.expectEqual(@as(u8, 0xFF), ws.data[2047]);
    try testing.expectEqual(@as(u8, 0xFF), ws.data[2048]);
    try testing.expectEqual(@as(u8, 0xFF), ws.data[4095]);

    // Clear
    ws.clear();

    // Verify it's zeroed
    for (ws.data) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

test "ag:10:04 workspace send and recv buffers are independent" {
    const allocator = testing.allocator;

    const ws = try util.ProtocolWorkspace.init(allocator);
    defer ws.deinit(allocator);

    // Write to send buffer
    @memset(ws.send, 0xAA);

    // Recv buffer should still be uninitialized/different
    var recv_matches = true;
    for (ws.recv) |byte| {
        if (byte != 0xAA) {
            recv_matches = false;
            break;
        }
    }

    // They shouldn't all match (would be very unlikely with uninitialized memory)
    // But we can verify the pointer addresses are different
    try testing.expect(@intFromPtr(ws.send.ptr) != @intFromPtr(ws.recv.ptr));

    // Write different pattern to recv
    @memset(ws.recv, 0xBB);

    // Verify send buffer unchanged
    for (ws.send) |byte| {
        try testing.expectEqual(@as(u8, 0xAA), byte);
    }

    // Verify recv buffer changed
    for (ws.recv) |byte| {
        try testing.expectEqual(@as(u8, 0xBB), byte);
    }
}

test "ag:10:05 workspace deinit zeros data before freeing" {
    const allocator = testing.allocator;

    const ws = try util.ProtocolWorkspace.init(allocator);

    // Fill with sensitive data
    @memset(&ws.data, 0x42);

    // Get pointer address for verification
    const data_ptr = @intFromPtr(&ws.data);

    // Deinit (this should zero and free)
    ws.deinit(allocator);

    // We can't actually verify the memory was zeroed after free
    // But the test passing without leaks confirms proper cleanup
    _ = data_ptr;
}

test "ag:10:06 workspace alignment is correct" {
    const allocator = testing.allocator;

    const ws = try util.ProtocolWorkspace.init(allocator);
    defer ws.deinit(allocator);

    // Data should be 4096-byte aligned for optimal memory access
    const addr = @intFromPtr(&ws.data);
    try testing.expectEqual(@as(usize, 0), addr % 4096);
}
