// src/cli/commands/release.zig
// Release Command
//
// Linear-only release workflow: verify signatures, fast-forward merge, tag, and broadcast

const std = @import("std");

const io = @import("io");
const Config = @import("config").Config;
const agent = @import("agent_client");
const errors = @import("cli_errors");
const git = @import("cli_git");
const ArgParser = @import("args").ArgParser;
const api = @import("nostr_api");
const bech32 = @import("bech32");

const CliError = errors.CliError;

/// Add repo tags to event from based-repo.json
pub fn addRepoTags(
    allocator: std.mem.Allocator,
    config: *Config,
    event: *api.Event,
    with_address: bool,
) CliError!void {
    const card_path = config.repoCardPath();

    // Read card
    const card_json = std.fs.cwd().readFileAlloc(allocator, card_path, 1024 * 1024) catch {
        return error.RepoCardNotFound;
    };
    defer allocator.free(card_json);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, card_json, .{});
    defer parsed.deinit();

    const card = parsed.value.object;

    // Get repo ID from name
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

    // Add address tag if requested
    if (with_address) {
        const key_name = try errors.getActiveKey();
        var client = try agent.Client.init(allocator, config);
        defer client.deinit();

        const npub = try client.npub(key_name);

        // Convert npub to hex
        var pubkey_buf: [32]u8 = undefined;
        const result = try bech32.Bech32.decode(npub, &pubkey_buf);
        if (!std.mem.eql(u8, result.hrp, "npub")) return error.InvalidNpub;

        var pubkey_hex: [64]u8 = undefined;
        _ = try std.fmt.bufPrint(&pubkey_hex, "{x}", .{std.fmt.fmtSliceHexLower(&pubkey_buf)});

        const address = try std.fmt.allocPrint(allocator, "30617:{s}:{s}", .{ &pubkey_hex, repo_id.items });
        defer allocator.free(address);

        try event.addTag(&.{ "a", address });
    }

    // Add hashtags
    if (card.get("hashtags")) |hashtags_val| {
        for (hashtags_val.array.items) |hashtag| {
            try event.addTag(&.{ "t", hashtag.string });
        }
    }
}

/// Unsigned commit info for error reporting
const UnsignedCommit = struct {
    short_hash: []const u8,
    reason: []const u8,

    pub fn deinit(self: *const UnsignedCommit, allocator: std.mem.Allocator) void {
        allocator.free(self.short_hash);
        allocator.free(self.reason);
    }
};

/// Check that branch exists
fn checkBranchExists(allocator: std.mem.Allocator, ref: []const u8) !void {
    if (!try git.refExists(allocator, ref)) {
        try io.eprint("Error: Branch '{s}' not found.\n", .{ref});
        return error.BranchNotFound;
    }
}

/// Check that branch is linearly rebased on base
fn checkLinear(allocator: std.mem.Allocator, base: []const u8, branch: []const u8) !void {
    const merge_base = try git.mergeBase(allocator, base, branch);
    defer allocator.free(merge_base);

    const base_tip = try git.revParse(allocator, base);
    defer allocator.free(base_tip);

    if (!std.mem.eql(u8, merge_base, base_tip)) {
        try io.eprint("Error: '{s}' is not rebased on top of '{s}'.\n", .{ branch, base });
        try io.eprint("Rebase your branch first:\n", .{});
        try io.eprint("  git checkout {s}\n", .{branch});
        try io.eprint("  git rebase {s}\n", .{base});
        return error.NotLinear;
    }

    // Check if branch is ahead
    const branch_tip = try git.revParse(allocator, branch);
    defer allocator.free(branch_tip);

    if (std.mem.eql(u8, base_tip, branch_tip)) {
        try io.eprint("Nothing to release — '{s}' is already at '{s}'.\n", .{ branch, base });
        return error.NothingToRelease;
    }
}

/// Verify all commits between base and branch are signed
fn checkSignatures(
    allocator: std.mem.Allocator,
    base: []const u8,
    branch: []const u8,
) !void {
    try io.print("Verifying commit signatures...\n", .{});

    const commits = try git.logRange(allocator, base, branch);
    defer {
        for (commits) |commit| {
            allocator.free(commit);
        }
        allocator.free(commits);
    }

    if (commits.len == 0) {
        try io.print("No new commits — nothing to verify.\n", .{});
        return;
    }

    // Reverse to chronological order (oldest first)
    std.mem.reverse([]const u8, commits);

    var unsigned = std.ArrayList(UnsignedCommit).init(allocator);
    defer {
        for (unsigned.items) |*item| {
            item.deinit(allocator);
        }
        unsigned.deinit();
    }

    for (commits) |commit| {
        const is_signed = try git.verifyCommit(allocator, commit);
        if (!is_signed) {
            const short = try git.revParseShort(allocator, commit);
            const reason = try allocator.dupe(u8, "verification failed");
            try unsigned.append(.{
                .short_hash = short,
                .reason = reason,
            });
        }
    }

    if (unsigned.items.len > 0) {
        try io.eprint("Error: The following commits are not properly signed or verifiable:\n", .{});
        for (unsigned.items) |item| {
            try io.eprint("  • {s}: {s}\n", .{ item.short_hash, item.reason });
        }
        try io.eprint("\nAll commits must be signed with a trusted key.\n", .{});
        try io.eprint("Fix with rebase + amend + resign, or use --skip-sig-check (not recommended).\n", .{});
        return error.UnsignedCommits;
    }

    try io.print("All {d} new commits are properly signed.\n", .{commits.len});
}

/// Fast-forward merge branch into base
fn fastForwardMerge(
    allocator: std.mem.Allocator,
    base: []const u8,
    branch: []const u8,
) !void {
    try git.checkout(allocator, base);
    try git.mergeFastForward(allocator, branch);
}

/// Create signed tag
fn tagSigned(
    allocator: std.mem.Allocator,
    version: []const u8,
    notes: ?[]const u8,
) !void {
    const tag_message = notes orelse version;
    try git.createSignedTag(allocator, version, tag_message);
    try io.print("Signed tag {s} created\n", .{version});
}

/// Release command
pub fn cmdRelease(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    try errors.insideRepo(false);

    if (parser.positionalCount() < 4) {
        try io.print("Usage: git based release <base> <branch> <version> [-m notes] [--skip-sig-check]\n", .{});
        return 1;
    }

    const base = parser.positional(1).?;
    const branch = parser.positional(2).?;
    const version = parser.positional(3).?;
    const notes = parser.option("notes") orelse parser.option("m");
    const skip_sig_check = parser.hasFlag("skip-sig-check");
    const key_name = try errors.getActiveKey();

    try io.print("Releasing {s} from {s} → {s}\n", .{ version, branch, base });

    // Pre-flight checks
    try checkBranchExists(allocator, base);
    try checkBranchExists(allocator, branch);
    try checkLinear(allocator, base, branch);
    if (!skip_sig_check) {
        try checkSignatures(allocator, base, branch);
    }

    // Git operations
    try fastForwardMerge(allocator, base, branch);
    try tagSigned(allocator, version, notes);

    // Broadcast release event
    try io.print("Broadcasting release to Nostr...\n", .{});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Build content
    var content = std.ArrayList(u8).init(allocator);
    defer content.deinit();

    try content.appendSlice(version);
    if (notes) |n| {
        try content.appendSlice("\n\n");
        try content.appendSlice(n);
    }

    // Build event
    var event = api.Event.init(allocator, api.Kind.release);
    defer event.deinit();

    try event.setContent(content.items);
    try event.addTag(&.{ "t", "release" });
    try event.addTag(&.{ "v", version });

    // Add repo tags
    try addRepoTags(allocator, config, &event, true);

    // Sign and broadcast
    try event.sign(&client, key_name);

    const event_path = try api.save(allocator, config, &event, version);
    defer allocator.free(event_path);

    const result = try api.broadcast(allocator, config, &event);
    defer result.deinit(allocator);

    try api.printBroadcastSummary(result, event_path, false);

    try io.print("\nRelease {s} complete!\n", .{version});
    try io.print("  • {s} fast-forwarded\n", .{base});
    try io.print("  • Signed tag created\n", .{});
    try io.print("  • Announced on Nostr (kind 30618)\n", .{});

    return 0;
}
