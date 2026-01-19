// Broadcast Commands
//
// Commands: announce, alert, rfc, release, broadcast (rebroadcast)

const std = @import("std");

const io = @import("io");
const Config = @import("config").Config;
const ArgParser = @import("args").ArgParser;
const bech32 = @import("bech32");
const agent = @import("agent_client");

const blossom = @import("nostr_blossom");
const api = @import("nostr_api");

const errors = @import("cli_errors");
const git = @import("cli_git");

const addRepoTags = @import("cli_commands_release").addRepoTags;

const CliError = errors.CliError;

fn validateAndConvertMention(allocator: std.mem.Allocator, mention: []const u8) ![]const u8 {
    if (std.mem.startsWith(u8, mention, "npub1")) {
        // Convert npub to hex
        var pubkey: [32]u8 = undefined;
        const result = bech32.Bech32.decode(mention, &pubkey) catch {
            try io.eprint("Invalid npub for mention: {s}\n", .{mention});
            return error.InvalidNpub;
        };
        if (!std.mem.eql(u8, result.hrp, "npub")) {
            try io.eprint("Invalid npub for mention: {s}\n", .{mention});
            return error.InvalidNpub;
        }

        return try std.fmt.allocPrint(allocator, "{x}", .{std.fmt.fmtSliceHexLower(&pubkey)});
    } else {
        // Validate hex pubkey
        if (mention.len != 64) {
            try io.eprint("Invalid pubkey for mention: {s} (expected 64 hex characters)\n", .{mention});
            return error.InvalidPubkey;
        }

        // Validate it's actually hex
        for (mention) |c| {
            if (!std.ascii.isHex(c)) {
                try io.eprint("Invalid pubkey for mention: {s} (not valid hex)\n", .{mention});
                return error.InvalidPubkey;
            }
        }

        return try allocator.dupe(u8, mention);
    }
}

pub fn cmdAnnounce(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    // Validate arguments
    if (parser.positionalCount() < 2) {
        try io.print("Usage: git based announce <message> [-t tag]... [-m npub]...\n", .{});
        return 1;
    }
    try errors.insideRepo(false);

    const message = parser.positional(1).?;
    const key_name = try errors.getActiveKey();

    try io.print("Announcing...\n", .{});

    // Initialize client
    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Build event
    var event = api.Event.init(allocator, api.Kind.text_note);
    defer event.deinit();

    try event.setContent(message);

    try addRepoTags(allocator, config, &event, true);

    // Add user tags
    const user_tags = try parser.multiOption(.{ "tag", "t" });
    defer parser.allocator.free(user_tags);
    for (user_tags) |t| {
        const stripped = if (std.mem.startsWith(u8, t, "#")) t[1..] else t;
        try event.addTag(&.{ "t", stripped });
    }
    // Add mentions
    const mentions = try parser.multiOption(.{ "mention", "m" });
    defer parser.allocator.free(mentions);
    for (mentions) |m| {
        const hex_key = try validateAndConvertMention(allocator, m);
        defer allocator.free(hex_key);
        try event.addTag(&.{ "p", hex_key });
    }

    // Reply-to
    if (parser.option("reply-to")) |reply| {
        try event.addTag(&.{ "e", reply });
    }

    // Alt text
    if (parser.option("alt")) |alt| {
        try event.addTag(&.{ "alt", alt });
    }

    // Sign and broadcast
    try event.sign(&client, key_name);

    const event_path = try api.save(allocator, config, &event, "announcement");
    defer allocator.free(event_path);

    const result = try api.broadcast(allocator, config, &event);
    defer result.deinit(allocator);

    try api.printBroadcastSummary(result, event_path, false);

    return 0;
}

/// Alert command
pub fn cmdAlert(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    try errors.insideRepo(false);

    if (parser.positionalCount() < 2) {
        try io.print("Usage: git based alert <message>\n", .{});
        return 1;
    }

    const message = parser.positional(1).?;
    const key_name = try errors.getActiveKey();

    try io.print("Sending alert...\n", .{});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Build event
    var event = api.Event.init(allocator, api.Kind.text_note);
    defer event.deinit();

    try event.setContent(message);
    try event.addTag(&.{ "t", "alert" });
    try event.addTag(&.{ "alt", "URGENT repo alert" });

    try addRepoTags(allocator, config, &event, true);

    // Sign and broadcast
    try event.sign(&client, key_name);

    const event_path = try api.save(allocator, config, &event, "alert");
    defer allocator.free(event_path);

    const result = try api.broadcast(allocator, config, &event);
    defer result.deinit(allocator);

    try api.printBroadcastSummary(result, event_path, false);

    return 0;
}

/// RFC command
pub fn cmdRfc(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    try errors.insideRepo(false);

    if (parser.positionalCount() < 2) {
        try io.print("Usage: git based rfc <title> [body]\n", .{});
        return 1;
    }

    const title = parser.positional(1).?;
    const body = parser.positional(2);
    const key_name = try errors.getActiveKey();

    try io.print("Posting RFC...\n", .{});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Build content
    var content = std.ArrayList(u8).init(allocator);
    defer content.deinit();

    try content.appendSlice("RFC: ");
    try content.appendSlice(title);
    if (body) |b| {
        try content.appendSlice("\n\n");
        try content.appendSlice(b);
    }

    // Build event
    var event = api.Event.init(allocator, api.Kind.text_note);
    defer event.deinit();

    try event.setContent(content.items);
    try event.addTag(&.{ "t", "rfc" });
    try event.addTag(&.{ "t", "proposal" });

    const alt_text = try std.fmt.allocPrint(allocator, "RFC: {s}", .{title});
    defer allocator.free(alt_text);
    try event.addTag(&.{ "alt", alt_text });

    try addRepoTags(allocator, config, &event, true);

    // Sign and broadcast
    try event.sign(&client, key_name);

    const event_path = try api.save(allocator, config, &event, "rfc");
    defer allocator.free(event_path);

    const result = try api.broadcast(allocator, config, &event);
    defer result.deinit(allocator);

    try api.printBroadcastSummary(result, event_path, false);

    return 0;
}

/// Rebroadcast saved event
pub fn cmdBroadcast(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    if (parser.positionalCount() < 2) {
        try io.print("Usage: git based broadcast <event.json>\n", .{});
        return 1;
    }

    const filepath = parser.positional(1).?;

    // Check file exists
    std.fs.cwd().access(filepath, .{}) catch {
        try io.eprint("Error: {s} not found or not readable.\n", .{filepath});
        return 1;
    };

    try io.print("Rebroadcasting {s}...\n", .{filepath});

    // Load event
    var event = try api.load(allocator, filepath);
    defer event.deinit();

    // Broadcast
    const result = try api.broadcast(allocator, config, &event);
    defer result.deinit(allocator);

    try api.printBroadcastSummary(result, filepath, false);

    return 0;
}

/// Profile command
pub fn cmdProfile(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const key_name = try errors.getActiveKey();

    const username = parser.option("username");
    const display_name = parser.option("display-name");
    const about = parser.option("about") orelse "";
    const picture = parser.option("picture") orelse parser.option("p");
    const banner = parser.option("banner") orelse parser.option("b");
    const nip05 = parser.option("nip05");
    const lud16 = parser.option("lud16");
    const website = parser.option("website");

    try io.print("Publishing profile...\n", .{});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    var event = try api.profile(
        allocator,
        username orelse key_name,
        display_name,
        about,
        picture,
        banner,
        nip05,
        lud16,
        website,
    );
    defer event.deinit();

    // Sign and broadcast
    try event.sign(&client, key_name);

    const event_path = try api.save(allocator, config, &event, "profile");
    defer allocator.free(event_path);

    const result = try api.broadcast(allocator, config, &event);
    defer result.deinit(allocator);

    try api.printBroadcastSummary(result, event_path, false);

    return 0;
}

/// Blossom upload command
pub fn cmdBlossom(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    if (parser.positionalCount() < 2) {
        try io.print("Usage: git based blossom <file>\n", .{});
        return 1;
    }

    const filepath = parser.positional(1).?;
    const key_name = try errors.getActiveKey();

    // Read file
    const file_data = std.fs.cwd().readFileAlloc(
        allocator,
        filepath,
        10 * 1024 * 1024, // 10MB max
    ) catch |err| {
        try io.eprint("Failed to read {s}: {}\n", .{ filepath, err });
        return 1;
    };
    defer allocator.free(file_data);

    const size_mb = @as(f64, @floatFromInt(file_data.len)) / (1024.0 * 1024.0);
    try io.print("Uploading {s} ({d:.2} MB) via Blossom...\n", .{ filepath, size_mb });

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const url = blossom.uploadToBlossom(
        allocator,
        &client,
        key_name,
        file_data,
        config.blossom_endpoints,
    ) catch |err| {
        try io.eprint("\n✗ Upload failed: {}\n", .{err});
        return 1;
    };
    defer allocator.free(url);

    try io.print("\n✓ Success! File is now decentralized and immutable.\n", .{});
    try io.print("   URL: {s}\n", .{url});

    // Extract hash from URL
    if (std.mem.lastIndexOfScalar(u8, url, '/')) |last_slash| {
        const hash = url[last_slash + 1 ..];
        try io.print("   Hash: {s}\n", .{hash});
    }

    try io.print("\nCopy the URL above — it works forever, anywhere.\n", .{});

    return 0;
}
