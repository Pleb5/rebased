// src/nostr/api.zig
// Nostr API - High-level functions for common Nostr operations
//
// SCOPE: Convenient Nostr event constructors, plus load, save and broadcast
// - Profile updates (kind 0)
// - Text notes (kind 1) - announce, alert, RFC
// - Repository cards (kind 30617, NIP-34)
// - Releases (kind 30618, NIP-34)
// - Event persistence and rebroadcasting

const std = @import("std");
const mem = std.mem;

const io = @import("io");
const Config = @import("config").Config;
const agent = @import("agent_client");

const Broadcaster = @import("nostr_broadcast").Broadcaster;

pub const Kind = @import("nostr_events").Kind;
pub const Event = @import("nostr_events").Event;
pub const Summary = @import("nostr_broadcast").Summary;

pub fn load(allocator: mem.Allocator, filepath: []const u8) !Event {
    const content = try std.fs.cwd().readFileAlloc(allocator, filepath, 10 * 1024 * 1024);
    defer allocator.free(content);

    return try Event.fromJson(allocator, content);
}

pub fn save(
    allocator: mem.Allocator,
    config: *const Config,
    event: *const Event,
    description: []const u8,
) ![]const u8 {
    const broadcasts_dir = config.broadcastsDir();

    // Ensure broadcasts directory exists
    std.fs.cwd().makePath(broadcasts_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };

    // Generate filename: timestamp-description.json
    const timestamp = std.time.timestamp();
    var tm_buf: [64]u8 = undefined;
    const tm = try std.fmt.bufPrint(
        &tm_buf,
        "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}-{d:0>2}-{d:0>2}Z",
        .{
            @divFloor(timestamp, 31536000) + 1970,
            @mod(@divFloor(timestamp, 2592000), 12) + 1,
            @mod(@divFloor(timestamp, 86400), 31) + 1,
            @mod(@divFloor(timestamp, 3600), 24),
            @mod(@divFloor(timestamp, 60), 60),
            @mod(timestamp, 60),
        },
    );

    // Sanitize description
    var safe_desc = std.ArrayList(u8).init(allocator);
    defer safe_desc.deinit();
    for (description) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.') {
            try safe_desc.append(c);
        } else {
            try safe_desc.append('-');
        }
    }

    const filename = try std.fmt.allocPrint(
        allocator,
        "{s}/{s}-{s}.json",
        .{ broadcasts_dir, tm, safe_desc.items },
    );

    // Write event JSON
    const file = try std.fs.cwd().createFile(filename, .{});
    defer file.close();

    var buf = std.ArrayList(u8).init(allocator);
    defer buf.deinit();

    try event.toJson(buf.writer());
    try file.writeAll(buf.items);
    try file.writeAll("\n");

    return filename;
}

pub fn broadcast(
    allocator: mem.Allocator,
    config: *const Config,
    event: *const Event,
) !Summary {
    var broadcaster = Broadcaster.init(
        allocator,
        config.write_relays,
        config.nostr_test_mode,
    );
    return try broadcaster.broadcast(event);
}

/// Create an announcement event (kind 1)
pub fn announcement(allocator: mem.Allocator, message: []const u8) !Event {
    var event = Event.init(allocator, Kind.text_note);
    try event.setContent(message);
    try event.addTag(&.{ "t", "announce" });
    try event.addTag(&.{ "t", "nostr" });
    try event.addTag(&.{ "t", "git" });
    return event;
}

/// Create an alert event (kind 1)
pub fn alert(allocator: mem.Allocator, message: []const u8) !Event {
    var event = Event.init(allocator, Kind.text_note);
    try event.setContent(message);
    try event.addTag(&.{ "t", "alert" });
    try event.addTag(&.{ "alt", "URGENT repo alert" });
    return event;
}

/// Create an RFC/proposal event (kind 1)
pub fn rfc(allocator: mem.Allocator, title: []const u8, body: ?[]const u8) !Event {
    var content = std.ArrayList(u8).init(allocator);
    defer content.deinit();

    try content.appendSlice("RFC: ");
    try content.appendSlice(title);
    if (body) |b| {
        try content.appendSlice("\n\n");
        try content.appendSlice(b);
    }

    var event = Event.init(allocator, Kind.text_note);
    try event.setContent(content.items);
    try event.addTag(&.{ "t", "rfc" });
    try event.addTag(&.{ "t", "proposal" });

    const alt_text = try std.fmt.allocPrint(allocator, "RFC: {s}", .{title});
    defer allocator.free(alt_text);
    try event.addTag(&.{ "alt", alt_text });

    return event;
}

/// Create a release event (kind 30618)
pub fn release(allocator: mem.Allocator, version: []const u8, notes: ?[]const u8) !Event {
    var content = std.ArrayList(u8).init(allocator);
    defer content.deinit();

    try content.appendSlice(version);
    if (notes) |n| {
        try content.appendSlice("\n\n");
        try content.appendSlice(n);
    }

    var event = Event.init(allocator, Kind.release);
    try event.setContent(content.items);
    try event.addTag(&.{ "t", "release" });
    try event.addTag(&.{ "v", version });

    return event;
}

/// Create a profile metadata event (kind 0)
pub fn profile(
    allocator: mem.Allocator,
    name: []const u8,
    display_name: ?[]const u8,
    about: []const u8,
    picture: ?[]const u8,
    banner: ?[]const u8,
    nip05: ?[]const u8,
    lud16: ?[]const u8,
    website: ?[]const u8,
) !Event {
    var content = std.ArrayList(u8).init(allocator);
    defer content.deinit();

    try content.appendSlice("{\"name\":");
    try std.json.encodeJsonString(name, .{}, content.writer());
    try content.appendSlice(",\"display_name\":");
    try std.json.encodeJsonString(display_name orelse name, .{}, content.writer());
    try content.appendSlice(",\"about\":");
    try std.json.encodeJsonString(about, .{}, content.writer());

    if (picture) |p| {
        try content.appendSlice(",\"picture\":");
        try std.json.encodeJsonString(p, .{}, content.writer());
    }
    if (banner) |b| {
        try content.appendSlice(",\"banner\":");
        try std.json.encodeJsonString(b, .{}, content.writer());
    }
    if (nip05) |n| {
        try content.appendSlice(",\"nip05\":");
        try std.json.encodeJsonString(n, .{}, content.writer());
    }
    if (lud16) |l| {
        try content.appendSlice(",\"lud16\":");
        try std.json.encodeJsonString(l, .{}, content.writer());
    }
    if (website) |w| {
        try content.appendSlice(",\"website\":");
        try std.json.encodeJsonString(w, .{}, content.writer());
    }

    try content.appendSlice("}");

    var event = Event.init(allocator, Kind.metadata);
    try event.setContent(content.items);
    return event;
}

/// Create a repository card event (kind 30617, NIP-34)
pub fn repoCard(allocator: mem.Allocator, card_json: []const u8) !Event {
    const parsed = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        card_json,
        .{},
    );
    defer parsed.deinit();

    const card = parsed.value.object;

    var event = Event.init(allocator, Kind.repository);
    try event.setContent("");

    // Extract repo ID from name
    const name = card.get("name").?.string;
    var repo_id = std.ArrayList(u8).init(allocator);
    defer repo_id.deinit();
    for (name) |c| {
        if (std.ascii.isAlphanumeric(c)) {
            try repo_id.append(std.ascii.toLower(c));
        } else if (c == ' ' or c == '_') {
            try repo_id.append('-');
        }
    }

    try event.addTag(&.{ "d", repo_id.items });
    try event.addTag(&.{ "name", name });

    if (card.get("description")) |desc| {
        try event.addTag(&.{ "description", desc.string });
    }

    if (card.get("clone")) |clone_arr| {
        for (clone_arr.array.items) |clone_url| {
            try event.addTag(&.{ "clone", clone_url.string });
        }
    }

    if (card.get("web")) |web_arr| {
        for (web_arr.array.items) |web_url| {
            try event.addTag(&.{ "web", web_url.string });
        }
    }

    if (card.get("relays")) |relays_arr| {
        for (relays_arr.array.items) |relay| {
            try event.addTag(&.{ "relay", relay.string });
        }
    }

    if (card.get("maintainers")) |maint_arr| {
        for (maint_arr.array.items) |maint| {
            try event.addTag(&.{ "maintainers", maint.string });
        }
    }

    if (card.get("hashtags")) |tags_arr| {
        for (tags_arr.array.items) |tag| {
            try event.addTag(&.{ "t", tag.string });
        }
    }

    if (card.get("euc")) |euc| {
        try event.addTag(&.{ "r", euc.string, "euc" });
    }

    return event;
}

pub fn printBroadcastSummary(result: Summary, path: []const u8, is_publish: bool) !void {
    try io.print("Broadcast complete: {d}/{d} relays accepted\n", .{
        result.succeeded,
        result.total,
    });
    try io.print("Event saved to: {s}\n", .{path});
    if (is_publish) {
        if (result.succeeded == result.total) {
            try io.print("\nRepository card broadcast successfully!\n", .{});
            try io.print("Your repo is now discoverable on Nostr.\n", .{});
        } else {
            try io.print("\nPartial success — some relays failed.\n", .{});
            try io.print("You can republish anytime with 'git based publish'\n", .{});
            try io.print("or rebroadcast manually: git based broadcast {s}\n", .{path});
        }
    } else {
        if (result.succeeded == result.total) {
            try io.print("\nEvent broadcast successfully!\n", .{});
        } else {
            try io.print("\nPartial success — some relays failed.\n", .{});
            try io.print("You can rebroadcast with:\n", .{});
            try io.print("  git based broadcast {s}\n", .{path});
        }
    }
}
