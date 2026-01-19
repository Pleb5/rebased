// Key Management Commands
//
// Commands: gen, add, switch, whoami, keyname, email, npub, nsec, sshpub

const std = @import("std");

const io = @import("io");
const Config = @import("config").Config;
const agent = @import("agent_client");
const errors = @import("cli_errors");
const git = @import("cli_git");
const ArgParser = @import("args").ArgParser;

const CliError = errors.CliError;

/// Generate a new keypair
pub fn cmdGen(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    if (parser.positionalCount() < 3) {
        try io.print("Usage: git based gen <name> <email>\n", .{});
        return 1;
    }

    const name = parser.positional(1).?;
    const email = parser.positional(2).?;

    try io.print("Generating new keypair: {s}\n", .{name});
    try io.print("You will be prompted for a PIN to protect this key.\n", .{});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Phase 1: Generate key (agent prompts for PIN)
    client.generateKey(name) catch |err| {
        try io.print("\nKey generation failed: {}\n", .{err});
        return 1;
    };

    // Set email
    client.setEmail(name, email) catch |err| {
        try io.print("Failed to set email: {}\n", .{err});
        return 1;
    };

    try io.print("Verify PIN...\n", .{});

    // Phase 2: Verify PIN by trying to access the key
    const verify = client.npub(name) catch {
        try io.print("\nPIN verification failed — the two entries did not match.\n", .{});
        try io.print("Key file has been deleted for security.\n", .{});

        // Delete key file
        const key_path = try config.keyPath(name);
        defer allocator.free(key_path);
        std.fs.cwd().deleteFile(key_path) catch {};

        return 1;
    };

    // Success - activate the key
    try activateKey(allocator, config, &client, name);

    try io.print("\nKey generated and encrypted successfully!\n", .{});
    try io.print("\nNext steps:\n", .{});
    try io.print("   git based whoami          # confirm your active npub\n", .{});
    try io.print("   git based init            # set up your project repo card\n", .{});
    try io.print("   git based publish         # broadcast your repo to Nostr\n", .{});

    _ = verify;
    return 0;
}

/// Import existing nsec as new key
pub fn cmdAdd(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    if (parser.positionalCount() < 3) {
        try io.print("Usage: git based add <name> <email>\n", .{});
        return 1;
    }

    const name = parser.positional(1).?;
    const email = parser.positional(2).?;

    try io.print("Importing new key: {s}\n", .{name});
    try io.print("You will be securely prompted for:\n", .{});
    try io.print("   1. Your nsec\n", .{});
    try io.print("   2. A new PIN (twice, for creation and verification)\n", .{});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Phase 1: Import nsec (agent prompts for nsec and PIN)
    client.addKey(name) catch |err| {
        try io.print("\nImport failed: {}\n", .{err});
        return 1;
    };
    // Set email
    client.setEmail(name, email) catch |err| {
        try io.print("Failed to set email: {}\n", .{err});
        return 1;
    };
    try io.print("\nKey imported and encrypted.\n", .{});
    // Success - activate the key
    try activateKey(allocator, config, &client, name);
    return 0;
}

/// Switch to a different key or list keys
pub fn cmdDel(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    if (parser.positional(1)) |name| {
        var client = try agent.Client.init(allocator, config);
        defer client.deinit();
        try client.deleteKey(name);
        try io.println("Key {s} deleted.", .{name});
        return 0;
    } else {
        try io.eprintln("No key name provided", .{});
        return 1;
    }
}

/// Switch to a different key or list keys
pub fn cmdSwitch(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const active = std.posix.getenv("BASED_ACTIVE") orelse "no-key-currently-active";

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // If no name provided, list keys
    if (parser.positionalCount() < 2) {
        const list = try client.listKeys();
        var it = list.keyIterator();
        while (it.next()) |key| {
            if (std.mem.eql(u8, key, active)) {
                try io.print("👤 {s}\n", .{key});
            } else {
                try io.print("   {s}\n", .{key});
            }
        }
        return 0;
    }
    // Switch to specified key
    const name = parser.positional(1).?;
    // Activate the key
    try activateKey(allocator, config, &client, name);
    return 0;
}

/// Show active key information
pub fn cmdWhoami(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const with_nsec = parser.hasFlag("with-nsec");

    const name = try errors.getActiveKey();

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const npub = try allocator.dupe(u8, try client.npub(name));
    defer allocator.free(npub);
    const email = try allocator.dupe(u8, try client.email(name));
    defer allocator.free(email);
    const ssh_pubkey = try allocator.dupe(u8, try client.sshPubkey(name));
    defer allocator.free(ssh_pubkey);

    // Print info
    try io.print("keyname: {s}\n", .{name});
    try io.print("email: {s}\n", .{email});
    try io.print("ssh pubkey: {s}\n", .{ssh_pubkey});
    try io.print("npub: {s}\n", .{npub});

    if (with_nsec) {
        try io.print("nsec: ", .{});
        // Note: Agent outputs nsec directly to stdout
        _ = client.nsec(name) catch |err| {
            try io.print("\n", .{});
            errors.printError(err, name);
            return 1;
        };
        try io.print("\n", .{});
    }

    return 0;
}

/// Simple getter commands
pub fn cmdKeyname(
    _: std.mem.Allocator,
    _: *const ArgParser,
    _: *Config,
) CliError!u8 {
    const name = errors.getActiveKey() catch return 1;
    try io.print("{s}\n", .{name});
    return 0;
}

pub fn cmdEmail(
    allocator: std.mem.Allocator,
    _: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const name = try errors.getActiveKey();

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const email = client.email(name) catch |err| {
        errors.printError(err, name);
        return 1;
    };

    try io.print("{s}\n", .{email});
    return 0;
}

pub fn cmdNpub(
    allocator: std.mem.Allocator,
    _: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const name = try errors.getActiveKey();

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const npub = client.npub(name) catch |err| {
        errors.printError(err, name);
        return 1;
    };
    try io.print("{s}\n", .{npub});
    return 0;
}

pub fn cmdNsec(
    allocator: std.mem.Allocator,
    _: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const name = try errors.getActiveKey();

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Agent outputs nsec directly
    _ = client.nsec(name) catch |err| {
        errors.printError(err, name);
        return 1;
    };

    return 0;
}

pub fn cmdSshpub(
    allocator: std.mem.Allocator,
    _: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const name = try errors.getActiveKey();

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const ssh_pubkey = client.sshPubkey(name) catch |err| {
        errors.printError(err, name);
        return 1;
    };

    try io.print("{s}\n", .{ssh_pubkey});
    return 0;
}

pub fn cmdLock(
    allocator: std.mem.Allocator,
    _: *const ArgParser,
    config: *Config,
) CliError!u8 {
    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    try client.unloadAll();

    try io.print("Locked: all keys unloaded\n", .{});
    return 0;
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Activate a key: configure git, update allowed file, show info
fn activateKey(
    allocator: std.mem.Allocator,
    config: *Config,
    client: *agent.Client,
    name: []const u8,
) !void {
    errors.checkShellSetup();

    const npub = try allocator.dupe(u8, try client.npub(name));
    defer allocator.free(npub);
    const email = try allocator.dupe(u8, try client.email(name));
    defer allocator.free(email);
    const ssh_pubkey = try allocator.dupe(u8, try client.sshPubkey(name));
    defer allocator.free(ssh_pubkey);

    // Update allowed file
    const allowed_path = try config.allowedPath();
    defer allocator.free(allowed_path);

    try git.ensureAllowedFile(allocator, allowed_path, name, ssh_pubkey);

    // Configure git
    try git.configureGit(allocator, name, email, ssh_pubkey);

    // Print info
    try io.print("name: {s}\n", .{name});
    try io.print("email: {s}\n", .{email});
    try io.print("npub: {s}\n", .{npub});
    try io.print("SSH:  {s}\n", .{ssh_pubkey});
}
