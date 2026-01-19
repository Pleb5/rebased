// Repository Commands
//
// Commands: init, publish

const std = @import("std");

const io = @import("io");
const Config = @import("config").Config;
const agent = @import("agent_client");
const errors = @import("cli_errors");
const git = @import("cli_git");
const ArgParser = @import("args").ArgParser;
const api = @import("nostr_api");

const CliError = errors.CliError;

pub fn cmdInit(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const name_opt = parser.option("name");
    const description_opt = parser.option("description");
    const origins = parser.hasFlag("origins") or parser.hasFlag("clones");
    const all_remotes = parser.hasFlag("all-remotes");
    const init_git = parser.hasFlag("git");

    const key_name = try errors.getActiveKey();

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const email = try client.email(key_name);
    const ssh_pubkey = try client.sshPubkey(key_name);

    if (init_git) {
        errors.insideRepo(true) catch {
            try io.eprint("No git repo found — initializing with 'master' branch\n", .{});
            try git.initRepo(allocator);
            if (try git.isRepoEmpty(allocator)) {
                try git.configureGit(allocator, key_name, email, ssh_pubkey);
                try git.createInitialCommit(allocator);
            }
        };
    }

    try errors.insideRepo(false);

    try git.configureGit(allocator, key_name, email, ssh_pubkey);

    const card_path = config.repoCardPath();

    if (std.fs.cwd().access(card_path, .{})) |_| {
        try io.eprint("{s} already exists.\n", .{card_path});
        try io.eprint("Edit it manually or remove it and re-run 'git based init'.\n", .{});
        return 1;
    } else |err| switch (err) {
        error.FileNotFound => {}, // proceed
        else => return err,
    }

    // Use arena allocator for JSON structure to simplify memory management
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const arena_alloc = arena.allocator();

    var card = std.json.ObjectMap.init(arena_alloc);

    // Add euc if present
    if (try git.getEuc(allocator)) |euc| {
        defer allocator.free(euc);
        const euc_value = try arena_alloc.dupe(u8, euc);
        try card.put("euc", .{ .string = euc_value });
    }

    // Get repo name
    const repo_name = name_opt orelse blk: {
        const cwd = std.fs.cwd();
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const path = try cwd.realpath(".", &buf);
        const basename = std.fs.path.basename(path);
        break :blk basename;
    };
    const name_copy = try arena_alloc.dupe(u8, repo_name);
    try card.put("name", .{ .string = name_copy });

    // Get description
    const description = description_opt orelse blk: {
        const stdin = std.io.getStdIn().reader();
        const stdout = std.io.getStdOut().writer();

        try stdout.print("Project description (default: 'This is a BASED project'): ", .{});

        var buf: [1024]u8 = undefined;
        const input = (try stdin.readUntilDelimiterOrEof(&buf, '\n')) orelse "";
        const trimmed = std.mem.trim(u8, input, " \r\n\t");

        break :blk if (trimmed.len > 0) trimmed else "This is a BASED project";
    };
    const desc_copy = try arena_alloc.dupe(u8, description);
    try card.put("description", .{ .string = desc_copy });

    // Build clone URLs array
    var clone_urls = std.json.Array.init(arena_alloc);

    if (origins or all_remotes) {
        const remotes = try git.getRemotes(allocator);
        defer {
            for (remotes) |remote| {
                allocator.free(remote);
            }
            allocator.free(remotes);
        }

        const targets = if (all_remotes) remotes else blk: {
            for (remotes) |remote| {
                if (std.mem.eql(u8, remote, "origin")) {
                    var single = try allocator.alloc([]const u8, 1);
                    single[0] = try allocator.dupe(u8, remote);
                    break :blk single;
                }
            }
            if (remotes.len > 0) {
                var single = try allocator.alloc([]const u8, 1);
                single[0] = try allocator.dupe(u8, remotes[0]);
                break :blk single;
            }
            break :blk &[_][]const u8{};
        };
        defer {
            if (!all_remotes) {
                for (targets) |t| allocator.free(t);
                allocator.free(targets);
            }
        }

        for (targets) |remote| {
            if (git.getRemoteUrl(allocator, remote)) |url| {
                defer allocator.free(url);
                const url_copy = try arena_alloc.dupe(u8, url);
                try clone_urls.append(.{ .string = url_copy });
            } else |_| {}
        }
    }

    try card.put("clone", .{ .array = clone_urls });

    // Empty array for "web"
    const web_urls = std.json.Array.init(arena_alloc);
    try card.put("web", .{ .array = web_urls });

    // Relays array
    var relay_array = std.json.Array.init(arena_alloc);
    for (config.write_relays) |relay| {
        const relay_copy = try arena_alloc.dupe(u8, relay);
        try relay_array.append(.{ .string = relay_copy });
    }
    try card.put("relays", .{ .array = relay_array });

    // Empty arrays for maintainers and hashtags
    const maintainers = std.json.Array.init(arena_alloc);
    try card.put("maintainers", .{ .array = maintainers });

    const hashtags = std.json.Array.init(arena_alloc);
    try card.put("hashtags", .{ .array = hashtags });

    // Write to file
    const file = try std.fs.cwd().createFile(card_path, .{});
    defer file.close();

    const root_value = std.json.Value{ .object = card };
    try std.json.stringify(root_value, .{ .whitespace = .indent_2 }, file.writer());
    try file.writeAll("\n");

    try io.print("Created {s}\n", .{card_path});
    try io.print("\nEdit it to customize description, relays, etc.\n", .{});
    try io.print("Then publish with:\n", .{});
    try io.print("  git based publish\n", .{});

    return 0;
}

pub fn cmdPublish(
    allocator: std.mem.Allocator,
    _: *const ArgParser,
    config: *Config,
) CliError!u8 {
    try errors.insideRepo(false);

    const card_path = config.repoCardPath();
    std.fs.cwd().access(card_path, .{}) catch {
        errors.printError(errors.CliError.RepoCardNotFound, null);
        return 1;
    };

    const key_name = try errors.getActiveKey();

    try io.print("Publishing repository card to Nostr...\n", .{});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Read card JSON
    const card_json = try std.fs.cwd().readFileAlloc(allocator, card_path, 1024 * 1024);
    defer allocator.free(card_json);

    // Parse card to build event
    const parsed = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        card_json,
        .{},
    );
    defer parsed.deinit();

    const card = parsed.value.object;

    // Build repository card event (kind 30617)
    var event = api.Event.init(allocator, api.Kind.repository);
    defer event.deinit();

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

    // Sign and broadcast
    try event.sign(&client, key_name);

    const event_path = try api.save(allocator, config, &event, "repo-card");
    defer allocator.free(event_path);

    const result = try api.broadcast(allocator, config, &event);
    defer result.deinit(allocator);

    try api.printBroadcastSummary(result, event_path, false);

    return 0;
}
