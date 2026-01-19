// Utility Commands
//
// Commands: nip05, gittr

const std = @import("std");

const io = @import("io");
const Config = @import("config").Config;
const agent = @import("agent_client");
const errors = @import("cli_errors");
const ArgParser = @import("args").ArgParser;
const bech32 = @import("bech32");

const CliError = errors.CliError;

/// NIP-05 verification setup
pub fn cmdNip05(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const domain = parser.option("domain") orelse parser.option("d") orelse {
        std.debug.print("Usage: git based nip05 -d <domain> [-u username] [-o output] [-r relay]...\n", .{});
        return 1;
    };

    const username = parser.option("username") orelse parser.option("u") orelse "";
    const output_opt = parser.option("output") orelse parser.option("o");
    const extra_relays = try parser.multiOption("relays");
    parser.allocator.free(extra_relays);
    const key_name = errors.getActiveKey() catch |err| {
        errors.printError(err, null);
        return 1;
    };

    try io.eprint("Generating NIP-05 setup for key: {s}\n", .{key_name});

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const npub = client.npub(key_name) catch |err| {
        errors.printError(err, key_name);
        return 1;
    };

    // Convert npub to hex
    var pubkey_buf: [32]u8 = undefined;
    const result = try bech32.Bech32.decode(npub, &pubkey_buf);
    if (!std.mem.eql(u8, result.hrp, "npub")) return error.InvalidNpub;

    var pubkey_hex: [64]u8 = undefined;
    _ = try std.fmt.bufPrint(&pubkey_hex, "{x}", .{std.fmt.fmtSliceHexLower(&pubkey_buf)});

    // Build identifier
    const identifier = if (username.len > 0)
        try std.fmt.allocPrint(allocator, "{s}@{s}", .{ username, domain })
    else
        try std.fmt.allocPrint(allocator, "@{s}", .{domain});
    defer allocator.free(identifier);

    const well_known_url = try std.fmt.allocPrint(
        allocator,
        "https://{s}/.well-known/nostr.json",
        .{domain},
    );
    defer allocator.free(well_known_url);

    // Build relay list
    var relay_list = std.ArrayList([]const u8).init(allocator);
    defer relay_list.deinit();

    for (config.write_relays) |relay| {
        try relay_list.append(relay);
    }
    for (extra_relays) |relay| {
        try relay_list.append(relay);
    }

    // Build JSON
    var json_buf = std.ArrayList(u8).init(allocator);
    defer json_buf.deinit();

    try json_buf.appendSlice("{\n");
    try json_buf.appendSlice("  \"names\": {\n");
    try json_buf.writer().print("    \"{s}\": \"{s}\"\n", .{
        if (username.len > 0) username else key_name,
        &pubkey_hex,
    });
    try json_buf.appendSlice("  },\n");
    try json_buf.appendSlice("  \"relays\": {\n");
    try json_buf.writer().print("    \"{s}\": [\n", .{&pubkey_hex});
    for (relay_list.items, 0..) |relay, i| {
        if (i > 0) try json_buf.appendSlice(",\n");
        try json_buf.writer().print("      \"{s}\"", .{relay});
    }
    try json_buf.appendSlice("\n    ]\n");
    try json_buf.appendSlice("  }\n");
    try json_buf.appendSlice("}\n");

    // Print instructions
    try io.print("\n{s}\n", .{"=" ** 60});
    try io.print("NIP-05 VERIFICATION SETUP\n", .{});
    try io.print("{s}\n", .{"=" ** 60});
    try io.print("→ Your NIP-05 address: {s}\n", .{identifier});
    try io.print("→ Verification URL: {s}\n", .{well_known_url});
    try io.print("\n1. Create this file at the above URL:\n\n", .{});
    try io.print("{s}\n", .{json_buf.items});

    if (output_opt) |output_path| {
        const file = try std.fs.cwd().createFile(output_path, .{});
        defer file.close();
        try file.writeAll(json_buf.items);
        try io.print("✓ Wrote NIP05 to {s}\n", .{output_path});
    } else {
        try io.print("   (Use --output /path/to/webroot to write the file automatically)\n", .{});
    }

    try io.print("\n2. Common hosting instructions:\n\n", .{});
    try io.print("   • Cloudflare: Add a page rule or upload to Workers Sites\n", .{});
    try io.print("   • Vercel/Netlify: Place nostr.json in /public/.well-known/\n", .{});
    try io.print("   • GitHub Pages: Commit to repo in /.well-known/nostr.json\n", .{});
    try io.print("   • Nginx/Apache: Serve from /.well-known/nostr.json with application/json\n", .{});
    try io.print("\n3. Wait 5–60 minutes for propagation, then refresh in clients.\n", .{});
    try io.print("   The ✅ checkmark should appear next to your name!\n\n", .{});

    return 0;
}

/// Open profile on Gittr
pub fn cmdGittr(
    allocator: std.mem.Allocator,
    _: *const ArgParser,
    config: *Config,
) CliError!u8 {
    const key_name = errors.getActiveKey() catch |err| {
        errors.printError(err, null);
        return 1;
    };

    var client = try agent.Client.init(allocator, config);
    defer client.deinit();

    const npub = client.npub(key_name) catch |err| {
        errors.printError(err, key_name);
        return 1;
    };

    const url = try std.fmt.allocPrint(allocator, "https://gittr.space/{s}", .{npub});
    defer allocator.free(url);

    try io.print("Opening {s}\n", .{url});

    // Open browser based on platform
    const builtin = @import("builtin");
    const result = switch (builtin.os.tag) {
        .macos => std.process.Child.run(.{
            .allocator = allocator,
            .argv = &.{ "open", url },
        }),
        .windows => std.process.Child.run(.{
            .allocator = allocator,
            .argv = &.{ "cmd", "/c", "start", "", url },
        }),
        else => std.process.Child.run(.{
            .allocator = allocator,
            .argv = &.{ "xdg-open", url },
        }),
    } catch {
        try io.eprint("Could not open browser automatically — visit the URL above manually.\n", .{});
        return 0;
    };

    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    return 0;
}
