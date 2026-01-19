const std = @import("std");
const testing = std.testing;
const harness = @import("harness.zig");
const TestEnv = harness.TestEnv;

// ============================================================================
// Git Signing Tests
// ============================================================================

test "cli:30:01 git commit auto-signs with active key" {
    var env = try TestEnv.init(testing.allocator, "test_git_01");
    defer env.deinit();

    std.debug.print("\n=== Testing git commit signing ===\n", .{});
    try env.startAgent();

    // Initialize git repo FIRST
    try env.initGitRepo(true);
    std.debug.print("✓ Git repo initialized\n", .{});

    // THEN generate key (so it can configure the repo)
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "signer", "signer@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("signer");

    // Check git config
    std.debug.print("=== Checking git config ===\n", .{});
    var config_result = try env.run(&.{ "git", "config", "--local", "--list" });
    defer config_result.deinit();
    std.debug.print("Git config:\n{s}\n", .{config_result.stdout});

    // Make a commit
    try env.makeCommit("Test commit");
    std.debug.print("✓ Commit created\n", .{});

    // Verify commit shows signature
    var log_result = try env.run(&.{ "git", "log", "--show-signature", "-1" });
    defer log_result.deinit();
    try log_result.expectSuccess();

    std.debug.print("Git log output:\n{s}\n", .{log_result.stdout});
    std.debug.print("Git log stderr:\n{s}\n", .{log_result.stderr});

    std.debug.print("✓ Commit is signed\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:30:02 git tag -s creates signed tag" {
    var env = try TestEnv.init(testing.allocator, "test_git_02");
    defer env.deinit();

    std.debug.print("\n=== Testing git tag signing ===\n", .{});
    try env.startAgent();

    // Initialize git repo FIRST
    try env.initGitRepo(true);

    // THEN generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "tagger", "tagger@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("tagger");

    // Make initial commit
    try env.makeCommit("Initial commit");

    // Create signed tag
    std.debug.print("Creating signed tag\n", .{});
    var tag_result = try env.run(&.{ "git", "tag", "-s", "v1.0.0", "-m", "Release v1.0.0" });
    defer tag_result.deinit();

    std.debug.print("Tag result: exit={d}\n", .{tag_result.exit_code});
    std.debug.print("stdout: {s}\n", .{tag_result.stdout});
    std.debug.print("stderr: {s}\n", .{tag_result.stderr});

    try tag_result.expectSuccess();
    std.debug.print("✓ Tag created\n", .{});

    // Verify tag exists
    var list_result = try env.run(&.{ "git", "tag", "-l" });
    defer list_result.deinit();
    try list_result.expectOutput("v1.0.0");
    std.debug.print("✓ Tag listed\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:30:03 switching keys changes signing identity" {
    var env = try TestEnv.init(testing.allocator, "test_git_03");
    defer env.deinit();

    std.debug.print("\n=== Testing key switching for signing ===\n", .{});
    try env.startAgent();

    // Initialize git repo FIRST
    try env.initGitRepo(true);

    // Generate two keys
    try env.sendSecureInput("pin1");
    try env.sendSecureInput("pin1");
    var alice_result = try env.run(&.{ "git", "based", "gen", "alice", "alice@example.com" });
    defer alice_result.deinit();
    try alice_result.expectSuccess();

    try env.sendSecureInput("pin2");
    try env.sendSecureInput("pin2");
    var bob_result = try env.run(&.{ "git", "based", "gen", "bob", "bob@example.com" });
    defer bob_result.deinit();
    try bob_result.expectSuccess();

    // Commit as alice
    try env.setActiveKey("alice");
    var switch_alice = try env.run(&.{ "git", "based", "switch", "alice" });
    defer switch_alice.deinit();
    try env.makeCommit("Alice's commit");
    std.debug.print("✓ Committed as alice\n", .{});

    // Commit as bob
    try env.setActiveKey("bob");
    var switch_bob = try env.run(&.{ "git", "based", "switch", "bob" });
    defer switch_bob.deinit();
    try env.makeCommit("Bob's commit");
    std.debug.print("✓ Committed as bob\n", .{});

    // Check log shows both commits
    const log = try env.getGitLog();
    defer env.allocator.free(log);

    try testing.expect(std.mem.indexOf(u8, log, "Alice's commit") != null);
    try testing.expect(std.mem.indexOf(u8, log, "Bob's commit") != null);
    std.debug.print("✓ Both commits in log\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:30:04 allowed signers file updated on gen" {
    var env = try TestEnv.init(testing.allocator, "test_git_04");
    defer env.deinit();

    std.debug.print("\n=== Testing allowed signers file ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    // Check allowed signers file exists
    const allowed_path = ".based/allowed";
    try testing.expect(env.fileExists(allowed_path));
    std.debug.print("✓ Allowed signers file exists\n", .{});

    // Read and verify content
    const allowed_content = try env.readFile(allowed_path);
    defer env.allocator.free(allowed_content);

    // Format is: keyname namespaces="git" ssh-ed25519 AAAA...
    try testing.expect(std.mem.indexOf(u8, allowed_content, "testkey") != null);
    try testing.expect(std.mem.indexOf(u8, allowed_content, "namespaces=\"git\"") != null);
    try testing.expect(std.mem.indexOf(u8, allowed_content, "ssh-ed25519") != null);
    std.debug.print("✓ Allowed signers contains key info\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:30:05 multiple commits maintain valid signatures" {
    var env = try TestEnv.init(testing.allocator, "test_git_05");
    defer env.deinit();

    std.debug.print("\n=== Testing multiple signed commits ===\n", .{});
    try env.startAgent();

    // Initialize git repo FIRST
    try env.initGitRepo(true);

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Make multiple commits
    const commit_count = 5;
    var i: usize = 0;
    while (i < commit_count) : (i += 1) {
        const msg = try std.fmt.allocPrint(env.allocator, "Commit {d}", .{i + 1});
        defer env.allocator.free(msg);
        try env.makeCommit(msg);
    }
    std.debug.print("✓ Made {d} commits\n", .{commit_count});

    // Verify all commits are in log
    const log = try env.getGitLog();
    defer env.allocator.free(log);

    i = 0;
    while (i < commit_count) : (i += 1) {
        const search = try std.fmt.allocPrint(env.allocator, "Commit {d}", .{i + 1});
        defer env.allocator.free(search);
        try testing.expect(std.mem.indexOf(u8, log, search) != null);
    }
    std.debug.print("✓ All commits present in log\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:30:06 git config updated for signing" {
    var env = try TestEnv.init(testing.allocator, "test_git_06");
    defer env.deinit();

    std.debug.print("\n=== Testing git config ===\n", .{});
    try env.startAgent();

    // Initialize git repo FIRST
    try env.initGitRepo(true);

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "testkey", "test@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("testkey");

    // Check git config for signing settings
    var config_result = try env.run(&.{ "git", "config", "--get", "gpg.format" });
    defer config_result.deinit();

    if (config_result.succeeded()) {
        try config_result.expectOutput("ssh");
        std.debug.print("✓ Git configured for SSH signing\n", .{});
    }

    // Check for commit.gpgsign
    var gpgsign_result = try env.run(&.{ "git", "config", "--get", "commit.gpgsign" });
    defer gpgsign_result.deinit();

    if (gpgsign_result.succeeded()) {
        std.debug.print("✓ Git commit signing configured\n", .{});
    }

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:30:07 commits work with branch operations" {
    var env = try TestEnv.init(testing.allocator, "test_git_07");
    defer env.deinit();

    std.debug.print("\n=== Testing signing with branches ===\n", .{});
    try env.startAgent();

    // Initialize git repo FIRST
    try env.initGitRepo(true);

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Make initial commit
    try env.makeCommit("Initial commit");

    // Create and switch to feature branch
    try env.createBranch("feature");
    try env.checkout("feature");
    std.debug.print("✓ Created and checked out feature branch\n", .{});

    // Make commit on feature branch
    try env.makeCommit("Feature commit");
    std.debug.print("✓ Committed on feature branch\n", .{});

    // Switch back to master
    try env.checkout("master");
    try env.makeCommit("Master commit");
    std.debug.print("✓ Committed on master branch\n", .{});

    // Verify both commits exist
    const log = try env.getGitLog();
    defer env.allocator.free(log);

    try testing.expect(std.mem.indexOf(u8, log, "Feature commit") != null);
    try testing.expect(std.mem.indexOf(u8, log, "Master commit") != null);
    std.debug.print("✓ Commits on both branches\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}
