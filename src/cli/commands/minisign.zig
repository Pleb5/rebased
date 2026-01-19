// File Commands
//
// Commands: profile, blossom, minisign-pubkey, minisign-sign, minisign-verify

const std = @import("std");

const io = @import("io");
const Config = @import("config").Config;
const agent = @import("agent_client");
const errors = @import("cli_errors");
const ArgParser = @import("args").ArgParser;
const api = @import("nostr_api").api;

const CliError = errors.CliError;

/// Minisign pubkey command
pub fn cmdMinisignPubkey(
    allocator: std.mem.Allocator,
    _: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const key_name = try errors.getActiveKey();

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const pubkey = try client.minisignPubkey(key_name);

    try io.print("{s}", .{pubkey});
    return 0;
}

/// Minisign sign command
pub fn cmdMinisignSign(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    if (parser.positionalCount() < 2) {
        try io.print("Usage: git based minisign-sign <file> [-t tag] [-o output]\n", .{});
        return 1;
    }

    const filepath = parser.positional(1).?;
    const tag = parser.option("tag") orelse parser.option("t") orelse "based";
    const output_opt = parser.option("output") orelse parser.option("o");

    const key_name = try errors.getActiveKey();

    // Determine output path
    const output_path = output_opt orelse blk: {
        const path = try std.fmt.allocPrint(allocator, "{s}.minisig", .{filepath});
        break :blk path;
    };
    defer if (output_opt == null) allocator.free(output_path);
    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Read file for hashing
    const file_data = std.fs.cwd().readFileAlloc(
        allocator,
        filepath,
        100 * 1024 * 1024, // 100MB max
    ) catch |err| {
        try io.eprint("Failed to read {s}: {}\n", .{ filepath, err });
        return 1;
    };
    defer allocator.free(file_data);

    // Calculate hashes
    var blake2b_hash: [64]u8 = undefined;
    std.crypto.hash.blake2.Blake2b512.hash(file_data, &blake2b_hash, .{});

    var sha256_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(file_data, &sha256_hash, .{});

    // Sign via agent
    const signature = client.minisignSign(
        key_name,
        &blake2b_hash,
        &sha256_hash,
        filepath,
        tag,
    ) catch |err| {
        errors.printError(err, key_name);
        try io.eprint("Signing failed\n", .{});
        return 1;
    };
    // Write signature
    const file = try std.fs.cwd().createFile(output_path, .{});
    defer file.close();
    try file.writeAll(signature);

    try io.print("Signed {s}\n", .{filepath});
    try io.print("Signature written to: {s}\n", .{output_path});

    // Parse and display trusted comment
    var lines = std.mem.splitScalar(u8, signature, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "trusted comment:")) {
            const trusted = line["trusted comment:".len..];

            // Look for npub in trusted comment
            var parts = std.mem.splitScalar(u8, trusted, '\t');
            while (parts.next()) |part| {
                if (std.mem.startsWith(u8, part, "npub:")) {
                    const npub = part["npub:".len..];
                    try io.print("Nostr identity: {s}\n", .{npub});
                    break;
                }
            }
            break;
        }
    }

    return 0;
}

/// Minisign verify command
pub fn cmdMinisignVerify(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    if (parser.positionalCount() < 3) {
        try io.eprint("Usage: git based minisign-verify <file> <pubkey>\n", .{});
        return 1;
    }

    const filepath = parser.positional(1).?;
    const pubkey_path = parser.positional(2).?;

    // Determine signature path
    const sig_path = try std.fmt.allocPrint(allocator, "{s}.minisig", .{filepath});
    defer allocator.free(sig_path);

    // Check signature exists
    std.fs.cwd().access(sig_path, .{}) catch {
        try io.eprint("Signature file not found: {s}\n", .{sig_path});
        return 1;
    };

    // Read files
    const signature_str = try std.fs.cwd().readFileAlloc(allocator, sig_path, 10 * 1024);
    defer allocator.free(signature_str);

    const pubkey_str = try std.fs.cwd().readFileAlloc(allocator, pubkey_path, 10 * 1024);
    defer allocator.free(pubkey_str);

    // Parse pubkey (extract the base64-encoded key from minisign format)
    const pubkey_b64 = blk: {
        var lines = std.mem.splitScalar(u8, pubkey_str, '\n');

        // Skip the comment line (should start with "untrusted comment:")
        if (lines.next()) |first_line| {
            const trimmed = std.mem.trim(u8, first_line, &std.ascii.whitespace);
            if (!std.mem.startsWith(u8, trimmed, "untrusted comment:")) {
                // If first line isn't a comment, treat it as the key
                if (trimmed.len > 0) break :blk trimmed;
            }
        }

        // The next non-empty line should be the public key
        while (lines.next()) |line| {
            const trimmed = std.mem.trim(u8, line, &std.ascii.whitespace);
            if (trimmed.len > 0) {
                break :blk trimmed;
            }
        }

        return error.InvalidPubkey;
    };

    // Decode base64 minisign public key to raw bytes
    var raw_pubkey_buf: [64]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const decoded_len = decoder.calcSizeForSlice(pubkey_b64) catch {
        try io.eprint("Failed to decode minisign public key\n", .{});
        return error.FailedToDecodePubkey;
    };

    if (decoded_len != 42) {
        try io.eprint("Invalid minisign pubkey length: expected 42, got {}\n", .{decoded_len});
        return error.InvalidPubkeyLength;
    }

    decoder.decode(&raw_pubkey_buf, pubkey_b64) catch {
        try io.eprint("Failed to decode minisign public key\n", .{});
        return error.FailedToDecodePubkey;
    };

    // Minisign format: 2 bytes alg + 8 bytes key_id + 32 bytes ed25519_pubkey
    // Extract just the Ed25519 public key (last 32 bytes)
    var pubkey: [32]u8 = undefined;
    @memcpy(&pubkey, raw_pubkey_buf[10..42]);

    // Read file data
    const file_data = try std.fs.cwd().readFileAlloc(
        allocator,
        filepath,
        100 * 1024 * 1024,
    );
    defer allocator.free(file_data);

    // Calculate hashes
    var blake2b_hash: [64]u8 = undefined;
    std.crypto.hash.blake2.Blake2b512.hash(file_data, &blake2b_hash, .{});

    var sha256_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(file_data, &sha256_hash, .{});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    // Verify via agent
    const veri = client.minisignVerify(
        &pubkey,
        &blake2b_hash,
        &sha256_hash,
        signature_str,
    ) catch |err| {
        errors.printError(err, null);
        try io.eprint("Verification failed\n", .{});
        return 1;
    };

    if (veri.valid) {
        try io.print("✓ Valid signature on {s}\n", .{filepath});

        // Parse and display trusted comment fields
        var parts = std.mem.splitScalar(u8, veri.comment, '\t');
        while (parts.next()) |part| {
            if (std.mem.startsWith(u8, part, "timestamp:")) {
                const timestamp_str = part["timestamp:".len..];
                const timestamp = std.fmt.parseInt(i64, timestamp_str, 10) catch continue;
                try io.print("  Signed: {d}\n", .{timestamp});
            } else if (std.mem.startsWith(u8, part, "file:")) {
                const filename = part["file:".len..];
                try io.print("  File: {s}\n", .{filename});
            } else if (std.mem.startsWith(u8, part, "tag:")) {
                const tag_val = part["tag:".len..];
                try io.print("  Tag: {s}\n", .{tag_val});
            } else if (std.mem.startsWith(u8, part, "npub:")) {
                const npub = part["npub:".len..];
                try io.print("  Nostr identity: {s}\n", .{npub});
            } else if (std.mem.startsWith(u8, part, "nostr_sig:")) {
                try io.print("  ✓ Nostr signature verified\n", .{});
            }
        }

        return 0;
    } else {
        try io.eprint("✗ Invalid or corrupted signature on {s}\n", .{filepath});
        return 1;
    }
}
