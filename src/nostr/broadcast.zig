// Nostr Broadcast - Multi-relay event publishing
//
// SCOPE: Publish events to multiple relays with result tracking
// - Sequential relay connections (single-threaded)
// - Per-relay success/failure tracking
// - Timeout handling
// - Best-effort delivery (continues on individual failures)
//
// USAGE:
//   var broadcaster = try Broadcaster.init(allocator, &relays);
//   defer broadcaster.deinit();
//   const results = try broadcaster.broadcast(&event);

const std = @import("std");
const mem = std.mem;

const RelayClient = @import("nostr_relay").RelayClient;
const Event = @import("nostr_events").Event;

pub const BroadcastResult = struct {
    relay: []const u8,
    success: bool,
    message: []const u8,
};

pub const Summary = struct {
    total: usize,
    succeeded: usize,
    failed: usize,
    results: []const BroadcastResult,

    pub fn deinit(self: *const Summary, allocator: mem.Allocator) void {
        for (self.results) |result| {
            allocator.free(result.relay);
            allocator.free(result.message);
        }
        allocator.free(self.results);
    }
};

pub const Broadcaster = struct {
    allocator: mem.Allocator,
    relays: []const []const u8,
    test_mode: bool,

    pub fn init(
        allocator: mem.Allocator,
        relays: []const []const u8,
        test_mode: bool,
    ) Broadcaster {
        return .{
            .allocator = allocator,
            .relays = relays,
            .test_mode = test_mode,
        };
    }

    /// Broadcast event to all configured relays
    pub fn broadcast(self: *Broadcaster, event: *const Event) !Summary {
        if (self.test_mode) {
            return self.mockBroadcast(event);
        }
        var results = std.ArrayList(BroadcastResult).init(self.allocator);
        errdefer {
            for (results.items) |result| {
                self.allocator.free(result.relay);
                self.allocator.free(result.message);
            }
            results.deinit();
        }

        var succeeded: usize = 0;
        var failed: usize = 0;

        for (self.relays) |relay_url| {
            const result = self.publishToRelay(relay_url, event) catch |err| blk: {
                // Connection or publish failed
                const msg = try std.fmt.allocPrint(
                    self.allocator,
                    "Error: {}",
                    .{err},
                );
                break :blk BroadcastResult{
                    .relay = try self.allocator.dupe(u8, relay_url),
                    .success = false,
                    .message = msg,
                };
            };

            if (result.success) {
                succeeded += 1;
            } else {
                failed += 1;
            }

            try results.append(result);
        }

        return Summary{
            .total = self.relays.len,
            .succeeded = succeeded,
            .failed = failed,
            .results = try results.toOwnedSlice(),
        };
    }

    fn mockBroadcast(self: *Broadcaster, event: *const Event) !Summary {
        _ = event;

        var results = try self.allocator.alloc(BroadcastResult, self.relays.len);

        for (self.relays, 0..) |relay_url, i| {
            results[i] = BroadcastResult{
                .relay = try self.allocator.dupe(u8, relay_url),
                .success = true,
                .message = try self.allocator.dupe(u8, "ok: test mode"),
            };
        }

        return Summary{
            .total = self.relays.len,
            .succeeded = self.relays.len,
            .failed = 0,
            .results = results,
        };
    }

    fn publishToRelay(
        self: *Broadcaster,
        relay_url: []const u8,
        event: *const Event,
    ) !BroadcastResult {
        // Connect to relay
        var client = RelayClient.connect(self.allocator, relay_url) catch |err| {
            const msg = try std.fmt.allocPrint(
                self.allocator,
                "Connection failed: {}",
                .{err},
            );
            return BroadcastResult{
                .relay = try self.allocator.dupe(u8, relay_url),
                .success = false,
                .message = msg,
            };
        };
        defer client.close();

        // Publish event
        const pub_result = client.publish(event) catch |err| {
            const msg = try std.fmt.allocPrint(
                self.allocator,
                "Publish failed: {}",
                .{err},
            );
            return BroadcastResult{
                .relay = try self.allocator.dupe(u8, relay_url),
                .success = false,
                .message = msg,
            };
        };

        return BroadcastResult{
            .relay = try self.allocator.dupe(u8, relay_url),
            .success = pub_result.accepted,
            .message = try self.allocator.dupe(u8, pub_result.message),
        };
    }
};
