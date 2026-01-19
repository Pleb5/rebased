// src/cli/git.zig
// Git Integration Helpers
//
// Functions for interacting with git configuration and the based allowed file.

const std = @import("std");

const io = @import("io");
const errors = @import("cli_errors");
const Config = @import("config").Config;
const agent = @import("agent_client");

/// Configure git for signing with the given key
pub fn configureGit(
    allocator: std.mem.Allocator,
    name: []const u8,
    email: []const u8,
    ssh_pubkey: []const u8,
) !void {
    // Check if in a git repo
    errors.insideRepo(true) catch {
        try io.eprint("Not configuring git. Not in repo.\n", .{});
        return;
    };

    // Find git-based binary path for signing
    const self_exe = try std.fs.selfExePathAlloc(allocator);
    defer allocator.free(self_exe);

    const git_settings = [_]struct { key: []const u8, value: []const u8 }{
        .{ .key = "user.name", .value = name },
        .{ .key = "user.email", .value = email },
        .{ .key = "gpg.format", .value = "ssh" },
        .{ .key = "gpg.ssh.program", .value = self_exe },
        .{ .key = "user.signingKey", .value = ssh_pubkey },
        .{ .key = "commit.gpgsign", .value = "true" },
        .{ .key = "tag.gpgsign", .value = "true" },
        .{ .key = "gpg.ssh.allowedSignersFile", .value = "~/.based/allowed" },
    };

    for (git_settings) |setting| {
        const result = std.process.Child.run(.{
            .allocator = allocator,
            .argv = &.{ "git", "config", setting.key, setting.value },
        }) catch |err| {
            try io.eprint("WARNING: Failed to configure git: {}\n", .{err});
            return;
        };
        defer allocator.free(result.stdout);
        defer allocator.free(result.stderr);

        if (result.term.Exited != 0) {
            try io.eprint("WARNING: Failed to set git config {s}\n", .{setting.key});
        }
    }

    try io.print("Git configured for signing.\n", .{});
}

/// Ensure key is in ~/.based/allowed file
pub fn ensureAllowedFile(
    allocator: std.mem.Allocator,
    allowed_path: []const u8,
    name: []const u8,
    ssh_pubkey: []const u8,
) !void {
    // Read existing allowed file
    var existing_lines = std.ArrayList([]const u8).init(allocator);
    defer {
        for (existing_lines.items) |line| {
            allocator.free(line);
        }
        existing_lines.deinit();
    }

    if (std.fs.cwd().readFileAlloc(allocator, allowed_path, 1024 * 1024)) |content| {
        defer allocator.free(content);
        var lines = std.mem.splitScalar(u8, content, '\n');
        while (lines.next()) |line| {
            if (line.len > 0) {
                try existing_lines.append(try allocator.dupe(u8, line));
            }
        }
    } else |_| {
        // File doesn't exist yet, that's fine
    }

    // Build desired line
    const desired_line = try std.fmt.allocPrint(
        allocator,
        "{s} namespaces=\"git\" {s}",
        .{ name, ssh_pubkey },
    );
    defer allocator.free(desired_line);

    // Check if already present
    for (existing_lines.items) |line| {
        if (std.mem.eql(u8, line, desired_line)) {
            return; // Already present
        }
    }

    // Append to file
    const file = try std.fs.cwd().createFile(allowed_path, .{
        .truncate = false,
        .read = false,
    });
    defer file.close();

    try file.seekFromEnd(0);
    try file.writeAll(desired_line);
    try file.writeAll("\n");

    // Set permissions to 0600
    if (@import("builtin").os.tag != .windows) {
        try file.chmod(0o600);
    }

    try io.print("Added key to allowed signers: {s}\n", .{allowed_path});
}

/// Get the earliest unique commit (root commit) for repo identification
pub fn getEuc(allocator: std.mem.Allocator) !?[]const u8 {
    const result = std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "rev-list", "--max-parents=0", "HEAD" },
    }) catch {
        return null;
    };
    defer allocator.free(result.stderr);

    if (result.term.Exited != 0 or result.stdout.len == 0) {
        allocator.free(result.stdout);
        return null;
    }

    // Get first line
    const first_line_end = std.mem.indexOfScalar(u8, result.stdout, '\n') orelse result.stdout.len;
    const euc = result.stdout[0..first_line_end];

    if (euc.len == 0) {
        allocator.free(result.stdout);
        return null;
    }

    // Return owned slice (caller must free)
    const owned = try allocator.dupe(u8, euc);
    allocator.free(result.stdout);
    return owned;
}

/// Get all git remotes
pub fn getRemotes(allocator: std.mem.Allocator) ![][]const u8 {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "remote" },
    });
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);

    if (result.term.Exited != 0) {
        allocator.free(result.stdout);
        return &[_][]const u8{};
    }

    var remotes = std.ArrayList([]const u8).init(allocator);
    errdefer {
        for (remotes.items) |remote| {
            allocator.free(remote);
        }
        remotes.deinit();
    }

    var lines = std.mem.splitScalar(u8, result.stdout, '\n');
    while (lines.next()) |line| {
        if (line.len > 0) {
            try remotes.append(try allocator.dupe(u8, line));
        }
    }

    allocator.free(result.stdout);
    return remotes.toOwnedSlice();
}

/// Get URL for a git remote
pub fn getRemoteUrl(allocator: std.mem.Allocator, remote: []const u8) ![]const u8 {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "remote", "get-url", remote },
    });
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);

    if (result.term.Exited != 0) {
        allocator.free(result.stdout);
        return error.RemoteNotFound;
    }

    // Trim newline
    const url = std.mem.trimRight(u8, result.stdout, "\n\r");
    const owned = try allocator.dupe(u8, url);
    allocator.free(result.stdout);
    return owned;
}

/// Initialize a git repository with master branch
pub fn initRepo(allocator: std.mem.Allocator) !void {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "init", "-b", "master" },
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (result.term.Exited != 0) {
        return error.GitInitFailed;
    }
}

/// Check if git status is empty (no files)
pub fn isRepoEmpty(allocator: std.mem.Allocator) !bool {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "status", "--porcelain" },
    });
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);

    if (result.term.Exited != 0) {
        allocator.free(result.stdout);
        return error.GitStatusFailed;
    }

    const empty = result.stdout.len == 0 or std.mem.trim(u8, result.stdout, " \n\r\t").len == 0;
    allocator.free(result.stdout);
    return empty;
}

/// Create initial commit with .gitignore
pub fn createInitialCommit(allocator: std.mem.Allocator) !void {
    // Create .gitignore
    const gitignore = try std.fs.cwd().createFile(".gitignore", .{});
    defer gitignore.close();
    try gitignore.writeAll("# Generated by rebased\n");

    // Add and commit
    var result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "add", ".gitignore" },
    });
    allocator.free(result.stdout);
    allocator.free(result.stderr);

    result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "commit", "-m", "Initial commit" },
    });
    allocator.free(result.stdout);
    allocator.free(result.stderr);
}

/// Check if a git ref (branch/tag) exists
pub fn refExists(allocator: std.mem.Allocator, ref: []const u8) !bool {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "rev-parse", "--verify", ref },
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    return result.term.Exited == 0;
}

/// Get the commit hash for a ref
pub fn revParse(allocator: std.mem.Allocator, ref: []const u8) ![]const u8 {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "rev-parse", ref },
    });
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);

    if (result.term.Exited != 0) {
        allocator.free(result.stdout);
        return error.RefNotFound;
    }

    const hash = std.mem.trimRight(u8, result.stdout, "\n\r");
    const owned = try allocator.dupe(u8, hash);
    allocator.free(result.stdout);
    return owned;
}

/// Get merge base between two refs
pub fn mergeBase(allocator: std.mem.Allocator, ref1: []const u8, ref2: []const u8) ![]const u8 {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "merge-base", ref1, ref2 },
    });
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);

    if (result.term.Exited != 0) {
        allocator.free(result.stdout);
        return error.MergeBaseFailed;
    }

    const base = std.mem.trimRight(u8, result.stdout, "\n\r");
    const owned = try allocator.dupe(u8, base);
    allocator.free(result.stdout);
    return owned;
}

/// Get list of commits between two refs (ref1..ref2)
pub fn logRange(allocator: std.mem.Allocator, base: []const u8, head: []const u8) ![][]const u8 {
    const range = try std.fmt.allocPrint(allocator, "{s}..{s}", .{ base, head });
    defer allocator.free(range);

    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "log", range, "--format=%H" },
    });
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);

    if (result.term.Exited != 0) {
        allocator.free(result.stdout);
        return error.GitLogFailed;
    }

    var commits = std.ArrayList([]const u8).init(allocator);
    errdefer {
        for (commits.items) |commit| {
            allocator.free(commit);
        }
        commits.deinit();
    }

    var lines = std.mem.splitScalar(u8, result.stdout, '\n');
    while (lines.next()) |line| {
        if (line.len > 0) {
            try commits.append(try allocator.dupe(u8, line));
        }
    }

    allocator.free(result.stdout);
    return commits.toOwnedSlice();
}

/// Verify a commit signature
pub fn verifyCommit(allocator: std.mem.Allocator, commit: []const u8) !bool {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "verify-commit", commit },
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    return result.term.Exited == 0;
}

/// Get short hash for a commit
pub fn revParseShort(allocator: std.mem.Allocator, commit: []const u8) ![]const u8 {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "rev-parse", "--short", commit },
    });
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);

    if (result.term.Exited != 0) {
        allocator.free(result.stdout);
        return error.RevParseFailed;
    }

    const short = std.mem.trimRight(u8, result.stdout, "\n\r");
    const owned = try allocator.dupe(u8, short);
    allocator.free(result.stdout);
    return owned;
}

/// Checkout a branch
pub fn checkout(allocator: std.mem.Allocator, ref: []const u8) !void {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "checkout", ref },
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (result.term.Exited != 0) {
        return error.CheckoutFailed;
    }
}

/// Fast-forward merge (--ff-only)
pub fn mergeFastForward(allocator: std.mem.Allocator, ref: []const u8) !void {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "merge", "--ff-only", ref },
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (result.term.Exited != 0) {
        return error.FastForwardFailed;
    }
}

/// Create a signed tag
pub fn createSignedTag(allocator: std.mem.Allocator, tag: []const u8, message: []const u8) !void {
    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "git", "tag", "-s", tag, "-m", message },
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (result.term.Exited != 0) {
        return error.TagCreationFailed;
    }
}
