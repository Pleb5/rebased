// Based Configuration - Config file management and paths
//
// SECURITY:
// - ~/.based must be mode 0700 (drwx------)
// - config.toml must be mode 0600 (-rw-------)
// - Refuses to run with incorrect permissions
//
// PATHS:
// - Config: ~/.based/config.toml
// - Keys: ~/.based/*.dat
// - Socket: ~/.based/agent.sock
// - Allowed: ~/.based/allowed
//
// CONFIG FORMAT (TOML):
// [relays]
// write = ["wss://relay.damus.io", ...]
//
// [blossom]
// endpoints = ["https://blossom.primal.net/media", ...]

const std = @import("std");
const fs = std.fs;
const mem = std.mem;
const builtin = @import("builtin");

const toml = @import("toml");

pub const Error = error{
    NoHomeDir,
    PermissionDenied,
    InvalidPermissions,
    ConfigNotFound,
    ConfigInvalid,
    Unseekable,
} || fs.File.OpenError || fs.File.ReadError || fs.File.WriteError || toml.Error || fs.Dir.MakeError || fs.Dir.ChmodError;

pub const Config = struct {
    allocator: mem.Allocator,
    doc: toml.Document,
    config_content: []const u8,
    based_dir: []const u8,
    config_path: []const u8,
    write_relays: []const []const u8,
    blossom_endpoints: []const []const u8,
    agent_cache_size: usize,
    agent_disuse_timeout_secs: i64,
    agent_maximum_timeout_secs: i64,
    nostr_test_mode: bool,
    default_logfile: []const u8,
    agent_logfile: []const u8,

    const default_write_relays = [_][]const u8{
        "wss://relay.damus.io",
        "wss://nos.lol",
        "wss://relay.nostr.bg",
        "wss://nostr.mom",
        "wss://relay.snort.social",
        "wss://nostr.oxtr.dev",
    };

    const default_blossom_endpoints = [_][]const u8{
        "https://blossom.primal.net/upload",
        "https://blossom.nostr.build/upload",
    };

    pub fn load(allocator: mem.Allocator, base_dir: ?[]const u8) !Config {
        const home = base_dir orelse std.posix.getenv("HOME") orelse return error.NoHomeDir;
        const based_dir = try fs.path.join(allocator, &.{ home, ".based" });
        errdefer allocator.free(based_dir);

        const config_path = try fs.path.join(allocator, &.{ based_dir, "config.toml" });
        errdefer allocator.free(config_path);

        try ensureBasedDir(based_dir);

        const config_content = try loadOrCreateConfig(allocator, config_path);
        errdefer allocator.free(config_content);

        var doc = try toml.Parser.parse(allocator, config_content);
        errdefer doc.deinit();

        const write_relays = if (doc.getTable("relays")) |relays_table|
            relays_table.getArray("write") orelse &default_write_relays
        else
            &default_write_relays;

        const blossom_endpoints = if (doc.getTable("blossom")) |blossom_table|
            blossom_table.getArray("endpoints") orelse &default_blossom_endpoints
        else
            &default_blossom_endpoints;

        const agent_cache_size = if (doc.getTable("agent")) |agent_table|
            agent_table.getUsize("cache_size") orelse 10
        else
            10;

        const agent_disuse_timeout_secs = if (doc.getTable("agent")) |agent_table|
            agent_table.getInteger("disuse_timeout_secs") orelse 3600
        else
            3600;

        const agent_maximum_timeout_secs = if (doc.getTable("agent")) |agent_table|
            agent_table.getInteger("maximum_timeout_secs") orelse 28800
        else
            28800;

        const nostr_test_mode = if (doc.getTable("settings")) |settings_table|
            settings_table.getBoolean("nostr_test_mode") orelse false
        else
            false;

        const default_logfile = try fs.path.join(allocator, &.{ home, ".based", "agent.log" });
        errdefer allocator.free(default_logfile);

        const agent_logfile = if (doc.getTable("agent")) |agent_table|
            agent_table.getString("logfile") orelse default_logfile
        else
            default_logfile;

        return Config{
            .allocator = allocator,
            .doc = doc,
            .config_content = config_content,
            .based_dir = based_dir,
            .config_path = config_path,
            .write_relays = write_relays,
            .blossom_endpoints = blossom_endpoints,
            .agent_cache_size = agent_cache_size,
            .agent_disuse_timeout_secs = agent_disuse_timeout_secs,
            .agent_maximum_timeout_secs = agent_maximum_timeout_secs,
            .nostr_test_mode = nostr_test_mode,
            .default_logfile = default_logfile,
            .agent_logfile = agent_logfile,
        };
    }

    pub fn deinit(self: *Config) void {
        self.doc.deinit();
        self.allocator.free(self.config_content);
        self.allocator.free(self.config_path);
        self.allocator.free(self.based_dir);
        self.allocator.free(self.default_logfile);
    }

    pub fn keyPath(self: *const Config, name: []const u8) ![]const u8 {
        const filename = try std.fmt.allocPrint(self.allocator, "{s}.dat", .{name});
        defer self.allocator.free(filename);
        return fs.path.join(self.allocator, &.{ self.based_dir, filename });
    }

    pub fn socketPath(self: *const Config) ![]const u8 {
        return fs.path.join(self.allocator, &.{ self.based_dir, "agent.sock" });
    }

    pub fn allowedPath(self: *const Config) ![]const u8 {
        return fs.path.join(self.allocator, &.{ self.based_dir, "allowed" });
    }

    pub fn broadcastsDir(_: *const Config) []const u8 {
        return "broadcasts";
    }

    pub fn repoCardPath(_: *const Config) []const u8 {
        return "based-repo.json";
    }

    pub fn getSelfPath(self: *const Config) ![]const u8 {
        var self_path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const self_path = try std.fs.selfExePath(&self_path_buf);
        return try self.allocator.dupe(u8, self_path);
    }
};

fn ensureBasedDir(path: []const u8) Error!void {
    fs.makeDirAbsolute(path) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };

    if (builtin.os.tag != .windows) {
        const mode: fs.File.Mode = 0o700;
        var dir = try fs.cwd().openDir(path, .{ .iterate = true });
        defer dir.close();
        try dir.chmod(mode);
        const stat = try dir.stat();
        const actual_mode = stat.mode & 0o777;
        if (actual_mode != mode) {
            std.debug.print(
                "CRITICAL: Permissions of {s} are {o} (expected 0700)\n" ++
                    "This is a security risk. Fix with: chmod 700 {s}\n",
                .{ path, actual_mode, path },
            );
            return error.InvalidPermissions;
        }
    }
}

fn loadOrCreateConfig(allocator: mem.Allocator, path: []const u8) Error![]const u8 {
    if (fs.cwd().readFileAlloc(allocator, path, 1024 * 1024)) |content| {
        return content;
    } else |err| switch (err) {
        error.FileNotFound => {
            const default_config =
                \\[relays]
                \\write = [
                \\  "wss://relay.damus.io",
                \\  "wss://nos.lol",
                \\  "wss://relay.nostr.bg",
                \\  "wss://nostr.mom",
                \\  "wss://relay.snort.social",
                \\  "wss://nostr.oxtr.dev",
                \\]
                \\nostr_test_mode = false
                \\
                \\[blossom]
                \\endpoints = [
                \\  "https://blossom.primal.net/upload",
                \\  "https://blossom.nostr.build/upload",
                \\]
                \\
                \\[agent]
                \\cache_size = 10
                \\disuse_timeout_secs = 3600
                \\maximum_timeout_secs = 28800
                \\
            ;

            const file = try fs.cwd().createFile(path, .{});
            defer file.close();

            try file.writeAll(default_config);

            if (@import("builtin").os.tag != .windows) {
                try file.chmod(0o600);
            }

            return try allocator.dupe(u8, default_config);
        },
        else => return err,
    }
}
