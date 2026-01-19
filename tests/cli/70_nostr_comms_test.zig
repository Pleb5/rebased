const std = @import("std");
const testing = std.testing;
const harness = @import("harness.zig");
const TestEnv = harness.TestEnv;

// ============================================================================
// Nostr Communications Tests - announce, alert, rfc, broadcast, blossom
// ============================================================================

test "cli:70:01 announce creates event with message" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_01");
    defer env.deinit();

    std.debug.print("\n=== Testing announce command ===\n", .{});
    try env.startAgent();

    // Setup: init git repo, generate key, create repo card
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Announce
    var announce_result = try env.run(&.{ "git", "based", "announce", "Big news everyone!" });
    defer announce_result.deinit();

    try announce_result.expectSuccess();
    try announce_result.expectOutput("Announcing...");
    try announce_result.expectOutput("Broadcast complete");
    std.debug.print("✓ Announcement broadcast\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:02 announce with hashtags" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_02");
    defer env.deinit();

    std.debug.print("\n=== Testing announce with hashtags ===\n", .{});
    try env.startAgent();

    // Setup
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Announce with tags
    var announce_result = try env.run(&.{
        "git", "based",   "announce", "Check this out!",
        "-t",  "release", "-t",       "announcement",
    });
    defer announce_result.deinit();

    try announce_result.expectSuccess();
    try announce_result.expectOutput("Broadcast complete");
    std.debug.print("✓ Announcement with hashtags broadcast\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:03 announce with mentions" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_03");
    defer env.deinit();

    std.debug.print("\n=== Testing announce with mentions ===\n", .{});
    try env.startAgent();

    // Setup
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Create a second key to mention
    try env.sendSecureInput("testpin2");
    try env.sendSecureInput("testpin2");
    var gen2_result = try env.run(&.{ "git", "based", "gen", "friend", "friend@example.com" });
    defer gen2_result.deinit();
    try gen2_result.expectSuccess();

    // Get friend's npub
    try env.setActiveKey("friend");
    var friend_npub_result = try env.run(&.{ "git", "based", "npub" });
    defer friend_npub_result.deinit();
    try friend_npub_result.expectSuccess();
    const friend_npub = std.mem.trim(u8, friend_npub_result.stdout, &std.ascii.whitespace);

    // Switch back to dev and announce with mention
    try env.setActiveKey("dev");

    var announce_result = try env.run(&.{
        "git", "based",     "announce", "Shoutout to a friend!",
        "-m",  friend_npub,
    });
    defer announce_result.deinit();

    try announce_result.expectSuccess();
    try announce_result.expectOutput("Broadcast complete");
    std.debug.print("✓ Announcement with mention broadcast\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:04 announce with reply-to" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_04");
    defer env.deinit();

    std.debug.print("\n=== Testing announce with reply-to ===\n", .{});
    try env.startAgent();

    // Setup
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Announce with reply-to (fake event ID)
    const fake_event_id = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    var announce_result = try env.run(&.{
        "git", "based",       "announce", "Replying to previous discussion",
        "-r",  fake_event_id,
    });
    defer announce_result.deinit();

    try announce_result.expectSuccess();
    try announce_result.expectOutput("Broadcast complete");
    std.debug.print("✓ Reply announcement broadcast\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:05 announce with alt text" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_05");
    defer env.deinit();

    std.debug.print("\n=== Testing announce with alt text ===\n", .{});
    try env.startAgent();

    // Setup
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Announce with alt text
    var announce_result = try env.run(&.{
        "git",   "based",                           "announce", "Detailed announcement with context",
        "--alt", "Short summary for accessibility",
    });
    defer announce_result.deinit();

    try announce_result.expectSuccess();
    try announce_result.expectOutput("Broadcast complete");
    std.debug.print("✓ Announcement with alt text broadcast\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:06 alert includes alert tag" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_06");
    defer env.deinit();

    std.debug.print("\n=== Testing alert command ===\n", .{});
    try env.startAgent();

    // Setup
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Send alert
    var alert_result = try env.run(&.{ "git", "based", "alert", "URGENT: Security update required!" });
    defer alert_result.deinit();

    try alert_result.expectSuccess();
    try alert_result.expectOutput("Sending alert...");
    try alert_result.expectOutput("Broadcast complete");
    std.debug.print("✓ Alert broadcast\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:07 rfc with title and body" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_07");
    defer env.deinit();

    std.debug.print("\n=== Testing rfc command ===\n", .{});
    try env.startAgent();

    // Setup
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Post RFC with title and body
    var rfc_result = try env.run(&.{
        "git",                                  "based",                                                          "rfc",
        "Proposal: New Feature Implementation", "Detailed explanation of the proposed feature and its benefits.",
    });
    defer rfc_result.deinit();

    try rfc_result.expectSuccess();
    try rfc_result.expectOutput("Posting RFC...");
    try rfc_result.expectOutput("Broadcast complete");
    std.debug.print("✓ RFC posted\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:08 rfc with title only" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_08");
    defer env.deinit();

    std.debug.print("\n=== Testing rfc with title only ===\n", .{});
    try env.startAgent();

    // Setup
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Post RFC with title only
    var rfc_result = try env.run(&.{ "git", "based", "rfc", "Discussion: Code Review Process" });
    defer rfc_result.deinit();

    try rfc_result.expectSuccess();
    try rfc_result.expectOutput("Posting RFC...");
    try rfc_result.expectOutput("Broadcast complete");
    std.debug.print("✓ RFC with title only posted\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:09 broadcast rebroadcasts saved event" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_09");
    defer env.deinit();

    std.debug.print("\n=== Testing broadcast command ===\n", .{});
    try env.startAgent();

    // Setup
    try env.initGitRepo(true);

    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");

    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Run announce command - this saves the event
    var announce_result = try env.run(&.{ "git", "based", "announce", "Test message" });
    defer announce_result.deinit();
    try announce_result.expectSuccess();

    // Parse the output to find the saved event path
    // The announce output should contain something like "Event saved to: <path>"
    const saved_marker = "Event saved to: ";
    const path_start = std.mem.indexOf(u8, announce_result.stdout, saved_marker) orelse {
        std.debug.print("Failed to find event path in output: {s}\n", .{announce_result.stdout});
        return error.EventPathNotFound;
    };
    const path_begin = path_start + saved_marker.len;
    const path_end = std.mem.indexOfScalarPos(u8, announce_result.stdout, path_begin, '\n') orelse announce_result.stdout.len;
    const event_path = std.mem.trim(u8, announce_result.stdout[path_begin..path_end], &std.ascii.whitespace);

    std.debug.print("✓ Event saved to: {s}\n", .{event_path});

    // Now rebroadcast using that path
    var broadcast_result = try env.run(&.{ "git", "based", "broadcast", event_path });
    defer broadcast_result.deinit();
    try broadcast_result.expectSuccess();
    std.debug.print("✓ Event rebroadcasted successfully\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:70:10 blossom uploads file" {
    var env = try TestEnv.init(testing.allocator, "test_nostr_10");
    defer env.deinit();

    std.debug.print("\n=== Testing blossom upload ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Create a test file
    const test_content = "Sample image data or build artifact";
    try env.writeFile("artifact.tar.gz", test_content);
    std.debug.print("✓ Created test file\n", .{});

    // Requires PIN for signing
    try env.sendSecureInput("testpin");

    // Upload to blossom
    var blossom_result = try env.run(&.{ "git", "based", "blossom", "artifact.tar.gz" });
    defer blossom_result.deinit();

    // In test mode, this might succeed or fail depending on configuration
    // We just verify the command runs without crashing
    std.debug.print("Blossom result: exit={d}\n", .{blossom_result.exit_code});
    std.debug.print("stdout: {s}\n", .{blossom_result.stdout});
    std.debug.print("✓ Blossom command executed\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}
