// Nostr Relay - NIP-01 relay communication protocol
//
// SCOPE: Client-side relay protocol implementation
// - Publishing events (EVENT)
// - Subscribing to events (REQ/CLOSE)
// - Handling relay responses (OK, NOTICE, EOSE)
// - Auth support (NIP-42)
//
// MESSAGE TYPES:
// - ["EVENT", <event>] - Publish event
// - ["REQ", <sub_id>, <filters>...] - Subscribe
// - ["CLOSE", <sub_id>] - Unsubscribe
// - ["OK", <event_id>, <accepted>, <message>] - Event acceptance status
// - ["EOSE", <sub_id>] - End of stored events
// - ["NOTICE", <message>] - Human-readable message
// - ["AUTH", <challenge>] - Auth request (NIP-42)

const std = @import("std");
const mem = std.mem;

const WebSocket = @import("nostr_websocket").WebSocket;
const Event = @import("nostr_events").Event;

const JsonError = error{
    UnexpectedToken,
    InvalidNumber,
    InvalidEnumTag,
    DuplicateField,
    UnknownField,
    MissingField,
    LengthMismatch,
    SyntaxError,
    UnexpectedEndOfInput,
    BufferUnderrun,
    ValueTooLong,
};

pub const RelayClient = struct {
    allocator: mem.Allocator,
    ws: WebSocket,
    url: []const u8,

    pub const Error = WebSocket.Error || error{
        RelayError,
        InvalidMessage,
        EventRejected,
    };

    pub fn connect(allocator: mem.Allocator, url: []const u8) Error!RelayClient {
        const ws = try WebSocket.connect(allocator, url);
        return RelayClient{
            .allocator = allocator,
            .ws = ws,
            .url = try allocator.dupe(u8, url),
        };
    }

    pub fn close(self: *RelayClient) void {
        self.ws.close();
        self.allocator.free(self.url);
    }

    /// Publish an event to the relay
    pub fn publish(self: *RelayClient, event: *const Event) Error!PublishResult {
        var msg = std.ArrayList(u8).init(self.allocator);
        defer msg.deinit();

        // Build ["EVENT", <event>] message
        try msg.appendSlice("[\"EVENT\",");
        try event.toJson(msg.writer());
        try msg.append(']');

        // Send to relay
        try self.ws.send(msg.items);

        // Wait for OK response
        var buf: [65536]u8 = undefined;
        const response = try self.ws.receive(&buf);

        // Parse response, converting JSON errors to RelayError
        return parseOkResponse(self.allocator, response) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.RelayError, // Convert all JSON parsing errors
        };
    }

    /// Subscribe to events matching filters
    pub fn subscribe(
        self: *RelayClient,
        sub_id: []const u8,
        filters: []const Filter,
    ) Error!void {
        var msg = std.ArrayList(u8).init(self.allocator);
        defer msg.deinit();

        try msg.appendSlice("[\"REQ\",");
        try std.json.encodeJsonString(sub_id, .{}, msg.writer());

        for (filters) |filter| {
            try msg.append(',');
            try filter.toJson(msg.writer());
        }

        try msg.append(']');
        try self.ws.send(msg.items);
    }

    /// Close a subscription
    pub fn unsubscribe(self: *RelayClient, sub_id: []const u8) Error!void {
        var msg: [256]u8 = undefined;
        const msg_str = try std.fmt.bufPrint(
            &msg,
            "[\"CLOSE\",\"{s}\"]",
            .{sub_id},
        );
        try self.ws.send(msg_str);
    }

    /// Receive next message from relay
    pub fn receive(self: *RelayClient, buf: []u8) Error!RelayMessage {
        const response = try self.ws.receive(buf);
        return parseRelayMessage(self.allocator, response) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidMessage => error.InvalidMessage,
            else => error.RelayError, // Convert all JSON parsing errors
        };
    }
};

pub const PublishResult = struct {
    accepted: bool,
    message: []const u8,
};

pub const RelayMessage = union(enum) {
    event: struct { sub_id: []const u8, event_json: []const u8 },
    ok: struct { event_id: []const u8, accepted: bool, message: []const u8 },
    eose: []const u8, // subscription_id
    notice: []const u8,
    auth: []const u8, // challenge
    closed: struct { sub_id: []const u8, message: []const u8 },
};

pub const Filter = struct {
    ids: ?[]const []const u8 = null,
    authors: ?[]const []const u8 = null,
    kinds: ?[]const u32 = null,
    since: ?i64 = null,
    until: ?i64 = null,
    limit: ?u32 = null,
    // Tags (e.g., #e, #p)
    e: ?[]const []const u8 = null,
    p: ?[]const []const u8 = null,

    pub fn toJson(self: *const Filter, writer: anytype) !void {
        try writer.writeAll("{");
        var first = true;

        if (self.ids) |ids| {
            if (!first) try writer.writeAll(",");
            first = false;
            try writer.writeAll("\"ids\":[");
            for (ids, 0..) |id, i| {
                if (i > 0) try writer.writeAll(",");
                try std.json.encodeJsonString(id, .{}, writer);
            }
            try writer.writeAll("]");
        }

        if (self.authors) |authors| {
            if (!first) try writer.writeAll(",");
            first = false;
            try writer.writeAll("\"authors\":[");
            for (authors, 0..) |author, i| {
                if (i > 0) try writer.writeAll(",");
                try std.json.encodeJsonString(author, .{}, writer);
            }
            try writer.writeAll("]");
        }

        if (self.kinds) |kinds| {
            if (!first) try writer.writeAll(",");
            first = false;
            try writer.writeAll("\"kinds\":[");
            for (kinds, 0..) |kind, i| {
                if (i > 0) try writer.writeAll(",");
                try writer.print("{d}", .{kind});
            }
            try writer.writeAll("]");
        }

        if (self.since) |since| {
            if (!first) try writer.writeAll(",");
            first = false;
            try writer.print("\"since\":{d}", .{since});
        }

        if (self.until) |until| {
            if (!first) try writer.writeAll(",");
            first = false;
            try writer.print("\"until\":{d}", .{until});
        }

        if (self.limit) |limit| {
            if (!first) try writer.writeAll(",");
            first = false;
            try writer.print("\"limit\":{d}", .{limit});
        }

        if (self.e) |e_tags| {
            if (!first) try writer.writeAll(",");
            first = false;
            try writer.writeAll("\"#e\":[");
            for (e_tags, 0..) |tag, i| {
                if (i > 0) try writer.writeAll(",");
                try std.json.encodeJsonString(tag, .{}, writer);
            }
            try writer.writeAll("]");
        }

        if (self.p) |p_tags| {
            if (!first) try writer.writeAll(",");
            first = false;
            try writer.writeAll("\"#p\":[");
            for (p_tags, 0..) |tag, i| {
                if (i > 0) try writer.writeAll(",");
                try std.json.encodeJsonString(tag, .{}, writer);
            }
            try writer.writeAll("]");
        }

        try writer.writeAll("}");
    }
};

fn parseOkResponse(allocator: mem.Allocator, response: []const u8) !PublishResult {
    // Parse ["OK", <event_id>, <accepted>, <message>]
    const parsed = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        response,
        .{},
    );
    defer parsed.deinit();

    const array = parsed.value.array;
    if (array.items.len < 3) return error.InvalidMessage;

    const msg_type = array.items[0].string;
    if (!mem.eql(u8, msg_type, "OK")) return error.InvalidMessage;

    const accepted = array.items[2].bool;
    const message = if (array.items.len > 3) array.items[3].string else "";

    return PublishResult{
        .accepted = accepted,
        .message = message,
    };
}

fn parseRelayMessage(allocator: mem.Allocator, response: []const u8) !RelayMessage {
    const parsed = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        response,
        .{},
    );
    defer parsed.deinit();

    const array = parsed.value.array;
    if (array.items.len == 0) return error.InvalidMessage;

    const msg_type = array.items[0].string;

    if (mem.eql(u8, msg_type, "EVENT")) {
        if (array.items.len < 3) return error.InvalidMessage;
        return .{
            .event = .{
                .sub_id = array.items[1].string,
                .event_json = response, // Return full response for parsing later
            },
        };
    } else if (mem.eql(u8, msg_type, "OK")) {
        if (array.items.len < 3) return error.InvalidMessage;
        const message = if (array.items.len > 3) array.items[3].string else "";
        return .{ .ok = .{
            .event_id = array.items[1].string,
            .accepted = array.items[2].bool,
            .message = message,
        } };
    } else if (mem.eql(u8, msg_type, "EOSE")) {
        if (array.items.len < 2) return error.InvalidMessage;
        return .{ .eose = array.items[1].string };
    } else if (mem.eql(u8, msg_type, "NOTICE")) {
        if (array.items.len < 2) return error.InvalidMessage;
        return .{ .notice = array.items[1].string };
    } else if (mem.eql(u8, msg_type, "AUTH")) {
        if (array.items.len < 2) return error.InvalidMessage;
        return .{ .auth = array.items[1].string };
    } else if (mem.eql(u8, msg_type, "CLOSED")) {
        if (array.items.len < 3) return error.InvalidMessage;
        return .{ .closed = .{
            .sub_id = array.items[1].string,
            .message = array.items[2].string,
        } };
    }

    return error.InvalidMessage;
}
