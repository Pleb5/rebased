// src/main.zig
// git-based - Unified cryptography with your npub
//
// THREE MODES:
//   1. Agent mode:  git-based agent [args...]
//   2. SSH mode:    git-based -Y sign -f /tmp/data -n git
//   3. CLI mode:    git-based <command> [args...]

const std = @import("std");
const builtin = @import("builtin");

const based = @import("based");

const io = based.io;
const agent_daemon = based.agent.daemon;
const Config = based.Config;
const ArgParser = based.ArgParser;
const errors = based.cli.errors;
const safeDispatch = based.cli.dispatch.safeDispatch;
const Usage = based.Usage;
const version = based.version;
const githash = based.githash;

pub const std_options: std.Options = .{
    .logFn = based.log.logFn,
};

pub fn main() !u8 {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);
    io.init();
    var parser = try ArgParser.init(allocator, args);
    defer parser.deinit();
    if (args.len > 1) {
        if (std.mem.eql(u8, args[1], "version")) {
            try io.print("git-based {s} {s}\n", .{ version, githash });
            return 0;
        }
        if (std.mem.eql(u8, args[1], "agent")) {
            return runAgent(allocator, parser.positionals(), parser.hasFlag("foreground"));
        }
        if (parser.isSshMode()) {
            return runSshSigner(allocator, parser.sshArgs());
        }
    }
    if (parser.positional(0) == null) {
        var usage = Usage.init();
        if (parser.hasFlag("help") or parser.hasFlag("h")) {
            try usage.printHelp();
        } else {
            try usage.printUsage();
        }
        return 0;
    }
    return runCli(allocator, &parser);
}

fn runAgent(allocator: std.mem.Allocator, agent_args: []const []const u8, foreground: bool) !u8 {
    if (agent_args.len > 1) {
        const subcmd = agent_args[1];
        if (std.mem.eql(u8, subcmd, "tty-update")) {
            if (agent_args.len == 1) {
                const tty_path = try based.cutil.getTtyName(allocator, std.posix.STDIN_FILENO);
                defer allocator.free(tty_path);
                return runTtyUpdate(allocator, tty_path);
            } else {
                return runTtyUpdate(allocator, agent_args[2]);
            }
        } else {
            try io.eprint("Unknown agent subcommand: {s}\n", .{subcmd});
            return 1;
        }
    }

    var config = Config.load(allocator, null) catch {
        try io.eprint("rebased: Failed to load config.\n", .{});
        return 1;
    };
    defer config.deinit();

    based.log.setFile(config.agent_logfile) catch |err| {
        std.log.warn("Cannot open log file: {}. Using stderr.", .{err});
    };
    defer based.log.closeFile();

    const d = agent_daemon.Daemon.init(allocator, &config);
    // If --foreground, run in foreground mode
    if (foreground) {
        return try d.startInForeground();
    } else {
        return try d.start();
    }
}

/// Update TTY for agent
fn runTtyUpdate(allocator: std.mem.Allocator, tty_path: []const u8) !u8 {
    // Get the current TTY

    var config = Config.load(allocator, null) catch {
        try io.eprint("rebased: Failed to load config.\n", .{});
        return 1;
    };
    defer config.deinit();

    var client = based.AgentClient.init(allocator, &config) catch {
        return 0; // Silently fail if agent not running
    };
    defer client.deinit();

    client.updateTty(tty_path) catch {
        return 0; // Silently fail
    };

    return 0;
}

/// SSH signing mode: Handle git's SSH signing requests
fn runSshSigner(allocator: std.mem.Allocator, ssh_args: []const []const u8) !u8 {
    // Git calls: git-based -Y sign -f /tmp/payload -n git
    // The payload file is always the last argument (based on experience)

    if (ssh_args.len == 0) {
        return fallbackToSshKeygen(allocator, ssh_args);
    }

    // Check if last argument is a file (signing request)
    const last_arg = ssh_args[ssh_args.len - 1];
    std.fs.cwd().access(last_arg, .{}) catch {
        // Not a file or doesn't exist → verification or other, fallback to ssh-keygen
        return fallbackToSshKeygen(allocator, ssh_args);
    };

    // This is a signing request
    const payload_path = last_arg;
    const output_path = try std.fmt.allocPrint(allocator, "{s}.sig", .{payload_path});
    defer allocator.free(output_path);

    // Get active key
    const name = errors.getActiveKey() catch {
        try io.eprint("rebased: No active key set.\n", .{});
        return 1;
    };

    // Load configuration to get socket path
    var config = Config.load(allocator, null) catch {
        try io.eprint("rebased: Failed to load config.\n", .{});
        return 1;
    };
    defer config.deinit();

    // Connect to agent
    var client = try based.AgentClient.init(allocator, &config);
    defer client.deinit();

    // Read payload
    const payload = std.fs.cwd().readFileAlloc(allocator, payload_path, 10 * 1024 * 1024) catch {
        try io.eprint("rebased: Failed to read payload file.\n", .{});
        return 1;
    };
    defer allocator.free(payload);

    // Prompt for PIN (visible because git eats stderr)
    //try io.print("Enter PIN: ", .{});

    // Sign with agent
    const signature = client.sshSign(name, payload, "git") catch |err| {
        try io.eprint("\n", .{});
        try io.eprint("rebased: Signing failed — wrong PIN? ({})\n", .{err});
        return 1;
    };

    // Clear PIN prompt line
    try io.print("\n", .{});

    // Write signature
    const output_file = try std.fs.cwd().createFile(output_path, .{});
    defer output_file.close();
    try output_file.writeAll(signature);

    return 0;
}

/// Fallback to ssh-keygen for verification or unknown operations
fn fallbackToSshKeygen(allocator: std.mem.Allocator, ssh_args: []const []const u8) !u8 {
    // Build argv: ["ssh-keygen", "-Y", ...ssh_args]
    var argv = std.ArrayList([]const u8).init(allocator);
    defer argv.deinit();

    try argv.append("ssh-keygen");
    try argv.append("-Y");
    try argv.appendSlice(ssh_args);

    var child = std.process.Child.init(argv.items, allocator);
    child.stdout_behavior = .Inherit;
    child.stderr_behavior = .Inherit;

    const term = try child.spawnAndWait();

    return switch (term) {
        .Exited => |code| code,
        else => 1,
    };
}

/// CLI mode: Handle all git-based commands
fn runCli(allocator: std.mem.Allocator, parser: *const ArgParser) !u8 {
    // Load configuration (needed by most commands)
    var config = Config.load(allocator, null) catch |err| {
        errors.printError(err, null);
        return 1;
    };
    defer config.deinit();
    return safeDispatch(allocator, parser, &config);
}
