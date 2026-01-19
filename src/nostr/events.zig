// src/nostr/events.zig
// Nostr Events - NIP-01 event creation, signing, and verification
//
// SCOPE: Implements core Nostr event structure and operations
// - Event creation and serialization
// - Signing via based-agent (BIP340)
// - Event verification
// - JSON serialization
//
// INTEGRATION: Uses based_agent_client for all cryptographic operations
//
// EVENT STRUCTURE (NIP-01):
// {
//   "id": "<32-byte hex sha256 of serialized event>",
//   "pubkey": "<32-byte hex schnorr pubkey>",
//   "created_at": <unix timestamp>,
//   "kind": <integer>,
//   "tags": [["tag", "value"], ...],
//   "content": "<arbitrary string>",
//   "sig": "<64-byte hex schnorr signature>"
// }

const std = @import("std");
const mem = std.mem;
const crypto = std.crypto;

const bech32 = @import("bech32");
const Client = @import("agent_client").Client;

pub const Kind = struct {
    pub const metadata: u32 = 0;
    pub const text_note: u32 = 1;
    pub const recommend_relay: u32 = 2;
    pub const contacts: u32 = 3;
    pub const encrypted_dm: u32 = 4;
    pub const deletion: u32 = 5;
    pub const repost: u32 = 6;
    pub const reaction: u32 = 7;
    pub const badge_award: u32 = 8;
    pub const channel_creation: u32 = 40;
    pub const channel_metadata: u32 = 41;
    pub const channel_message: u32 = 42;
    pub const channel_hide_message: u32 = 43;
    pub const channel_mute_user: u32 = 44;
    pub const file_metadata: u32 = 1063;
    pub const live_event: u32 = 30311;
    pub const repository: u32 = 30617; // NIP-34
    pub const release: u32 = 30618; // NIP-34
    pub const auth: u32 = 22242; // NIP-42
    pub const blossom_auth: u32 = 27235; // Blossom
};

pub fn npubToHex(npub: []const u8) ![32]u8 {
    var decoded: [32]u8 = undefined;
    const result = try bech32.Bech32.decode(npub, &decoded);

    if (!mem.eql(u8, result.hrp, "npub")) {
        return error.InvalidNpub;
    }
    if (result.data.len != 32) {
        return error.InvalidNpub;
    }

    return decoded;
}

pub fn hexToNpub(hex: []const u8, out: []u8) ![]const u8 {
    var pubkey: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pubkey, hex);
    return bech32.Bech32.encode("npub", &pubkey, out);
}

pub const Event = struct {
    allocator: mem.Allocator,
    id: [32]u8,
    pubkey: [32]u8,
    created_at: i64,
    kind: u32,
    tags: std.ArrayList(Tag),
    content: []const u8,
    sig: [64]u8,
    signed: bool,

    pub const Tag = []const []const u8;

    /// Create a new unsigned event
    pub fn init(allocator: mem.Allocator, kind: u32) Event {
        return .{
            .allocator = allocator,
            .id = undefined,
            .pubkey = undefined,
            .created_at = std.time.timestamp(),
            .kind = kind,
            .tags = std.ArrayList(Tag).init(allocator),
            .content = "",
            .sig = undefined,
            .signed = false,
        };
    }

    /// Free all allocated memory
    pub fn deinit(self: *Event) void {
        for (self.tags.items) |tag| {
            for (tag) |item| {
                self.allocator.free(item);
            }
            self.allocator.free(tag);
        }
        self.tags.deinit();
        if (self.content.len > 0) {
            self.allocator.free(self.content);
        }
    }

    /// Set event content (allocates copy)
    pub fn setContent(self: *Event, content: []const u8) !void {
        if (self.content.len > 0) {
            self.allocator.free(self.content);
        }
        self.content = try self.allocator.dupe(u8, content);
    }

    /// Set custom created_at timestamp
    pub fn setCreatedAt(self: *Event, created_at: i64) void {
        self.created_at = created_at;
    }

    /// Add a tag to the event
    pub fn addTag(self: *Event, values: []const []const u8) !void {
        const tag = try self.allocator.alloc([]const u8, values.len);
        for (values, 0..) |value, i| {
            tag[i] = try self.allocator.dupe(u8, value);
        }
        try self.tags.append(tag);
    }

    /// Sign the event using the agent
    pub fn sign(self: *Event, client: *Client, key_name: []const u8) !void {
        // Get pubkey from agent
        self.pubkey = try npubToHex(try client.npub(key_name));
        // Compute event ID
        self.id = try self.computeId();

        // Sign with agent
        const sig = try client.nostrSign(key_name, &self.id);

        self.sig = sig.*;
        self.signed = true;
    }

    /// Verify event signature
    pub fn verify(self: *const Event, client: *Client) !bool {
        const computed_id = try self.computeId();

        if (!mem.eql(u8, &self.id, &computed_id)) {
            return false;
        }

        return try client.bip340Verify(&self.pubkey, &self.id, &self.sig);
    }

    pub fn computeId(self: *const Event) ![32]u8 {
        var buf = std.ArrayList(u8).init(self.allocator);
        defer buf.deinit();

        const writer = buf.writer();

        // Serialize: [0, pubkey_hex, created_at, kind, tags, content]
        try writer.writeAll("[0,\"");
        for (self.pubkey) |byte| {
            try writer.print("{x:0>2}", .{byte});
        }
        try writer.print("\",{d},{d},[", .{ self.created_at, self.kind });

        for (self.tags.items, 0..) |tag, i| {
            if (i > 0) try writer.writeAll(",");
            try writer.writeAll("[");
            for (tag, 0..) |value, j| {
                if (j > 0) try writer.writeAll(",");
                try std.json.encodeJsonString(value, .{}, writer);
            }
            try writer.writeAll("]");
        }

        try writer.writeAll("],");
        try std.json.encodeJsonString(self.content, .{}, writer);
        try writer.writeAll("]");

        // Hash the serialized data
        var hash: [32]u8 = undefined;
        crypto.hash.sha2.Sha256.hash(buf.items, &hash, .{});
        return hash;
    }

    /// Serialize event to JSON
    pub fn toJson(self: *const Event, writer: anytype) !void {
        try writer.writeAll("{");

        // id
        try writer.writeAll("\"id\":\"");
        for (self.id) |byte| {
            try writer.print("{x:0>2}", .{byte});
        }
        try writer.writeAll("\",");

        // pubkey
        try writer.writeAll("\"pubkey\":\"");
        for (self.pubkey) |byte| {
            try writer.print("{x:0>2}", .{byte});
        }
        try writer.writeAll("\",");

        // created_at
        try writer.print("\"created_at\":{d},", .{self.created_at});

        // kind
        try writer.print("\"kind\":{d},", .{self.kind});

        // tags
        try writer.writeAll("\"tags\":[");
        for (self.tags.items, 0..) |tag, i| {
            if (i > 0) try writer.writeAll(",");
            try writer.writeAll("[");
            for (tag, 0..) |value, j| {
                if (j > 0) try writer.writeAll(",");
                try std.json.encodeJsonString(value, .{}, writer);
            }
            try writer.writeAll("]");
        }
        try writer.writeAll("],");

        // content
        try writer.writeAll("\"content\":");
        try std.json.encodeJsonString(self.content, .{}, writer);
        try writer.writeAll(",");

        // sig
        try writer.writeAll("\"sig\":\"");
        for (self.sig) |byte| {
            try writer.print("{x:0>2}", .{byte});
        }
        try writer.writeAll("\"}");
    }

    /// Parse event from JSON with proper error handling and cleanup
    pub fn fromJson(allocator: mem.Allocator, json_str: []const u8) !Event {
        const parsed = try std.json.parseFromSlice(
            std.json.Value,
            allocator,
            json_str,
            .{},
        );
        defer parsed.deinit();

        const obj = parsed.value.object;

        // Parse and validate hex fields
        const id_str = obj.get("id") orelse return error.MissingIdField;
        if (id_str != .string) return error.InvalidIdType;
        if (id_str.string.len != 64) return error.InvalidIdLength;
        var id: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&id, id_str.string) catch return error.InvalidIdHex;

        const pubkey_str = obj.get("pubkey") orelse return error.MissingPubkeyField;
        if (pubkey_str != .string) return error.InvalidPubkeyType;
        if (pubkey_str.string.len != 64) return error.InvalidPubkeyLength;
        var pubkey: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&pubkey, pubkey_str.string) catch return error.InvalidPubkeyHex;

        const sig_str = obj.get("sig") orelse return error.MissingSignatureField;
        if (sig_str != .string) return error.InvalidSignatureType;
        if (sig_str.string.len != 128) return error.InvalidSignatureLength;
        var sig: [64]u8 = undefined;
        _ = std.fmt.hexToBytes(&sig, sig_str.string) catch return error.InvalidSignatureHex;

        // Parse numeric and string fields
        const created_at_val = obj.get("created_at") orelse return error.MissingCreatedAtField;
        if (created_at_val != .integer) return error.InvalidCreatedAtType;

        const kind_val = obj.get("kind") orelse return error.MissingKindField;
        if (kind_val != .integer) return error.InvalidKindType;

        const content_val = obj.get("content") orelse return error.MissingContentField;
        if (content_val != .string) return error.InvalidContentType;

        // Create event - this allocates the tags ArrayList
        var event = Event.init(allocator, @intCast(kind_val.integer));
        errdefer event.deinit();

        // Set basic fields
        event.id = id;
        event.pubkey = pubkey;
        event.created_at = created_at_val.integer;
        event.sig = sig;
        event.signed = true;

        // Allocate and set content
        event.content = try allocator.dupe(u8, content_val.string);

        // Parse tags array
        const tags_val = obj.get("tags") orelse return error.MissingTagsField;
        if (tags_val != .array) return error.InvalidTagsType;

        for (tags_val.array.items) |tag_val| {
            if (tag_val != .array) return error.InvalidTagFormat;

            const tag_items = tag_val.array.items;
            if (tag_items.len == 0) continue; // Skip empty tags

            // Allocate tag array
            var tag = try allocator.alloc([]const u8, tag_items.len);
            errdefer {
                // Free any strings we've allocated so far
                for (tag, 0..) |item, idx| {
                    if (idx < tag_items.len) {
                        if (item.len > 0) allocator.free(item);
                    }
                }
                allocator.free(tag);
            }

            // Copy each tag item
            for (tag_items, 0..) |item_val, j| {
                if (item_val != .string) return error.InvalidTagItemType;
                tag[j] = try allocator.dupe(u8, item_val.string);
            }

            try event.tags.append(tag);
        }

        return event;
    }
};
