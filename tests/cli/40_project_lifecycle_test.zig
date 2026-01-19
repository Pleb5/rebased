const std = @import("std");
const testing = std.testing;
const harness = @import("harness.zig");
const TestEnv = harness.TestEnv;

// ============================================================================
// Project Lifecycle Tests - init, publish, release, profile
// ============================================================================

test "cli:40:01 init creates based-repo.json" {
    var env = try TestEnv.init(testing.allocator, "test_proj_01");
    defer env.deinit();

    std.debug.print("\n=== Testing init command ===\n", .{});
    try env.startAgent();

    // Initialize git repo first
    try env.initGitRepo(true);

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Run init
    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test Project", "--description", "A test project" });
    defer init_result.deinit();
    try init_result.expectSuccess();
    std.debug.print("✓ Init command succeeded\n", .{});

    // Verify based-repo.json exists
    try testing.expect(env.fileExists("based-repo.json"));
    std.debug.print("✓ based-repo.json created\n", .{});

    // Read and verify content
    const content = try env.readFile("based-repo.json");
    defer env.allocator.free(content);

    try testing.expect(std.mem.indexOf(u8, content, "Test Project") != null);
    try testing.expect(std.mem.indexOf(u8, content, "A test project") != null);
    try testing.expect(std.mem.indexOf(u8, content, "\"clone\"") != null);
    try testing.expect(std.mem.indexOf(u8, content, "\"web\"") != null);
    std.debug.print("✓ Repo card contains expected fields\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:40:02 init --git creates repo with master branch" {
    var env = try TestEnv.init(testing.allocator, "test_proj_02");
    defer env.deinit();

    std.debug.print("\n=== Testing init --git ===\n", .{});
    try env.startAgent();

    // Generate key first
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Run init --git (should create repo)
    var init_result = try env.run(&.{ "git", "based", "init", "--git", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();
    std.debug.print("✓ Init --git succeeded\n", .{});

    // Verify git repo exists
    try testing.expect(env.fileExists(".git"));
    std.debug.print("✓ Git repo created\n", .{});

    // Verify master branch
    var branch_result = try env.run(&.{ "git", "branch", "--show-current" });
    defer branch_result.deinit();
    try branch_result.expectSuccess();
    try branch_result.expectOutput("master");
    std.debug.print("✓ Master branch created\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:40:03 init --clones populates from origin remote" {
    var env = try TestEnv.init(testing.allocator, "test_proj_03");
    defer env.deinit();

    std.debug.print("\n=== Testing init --clones ===\n", .{});
    try env.startAgent();

    // Initialize git repo
    try env.initGitRepo(true);

    // Add origin remote
    try env.addGitRemote("origin", "https://github.com/example/test.git");
    std.debug.print("✓ Added origin remote\n", .{});

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Run init --clones
    var init_result = try env.run(&.{ "git", "based", "init", "--clones", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();
    std.debug.print("✓ Init --clones succeeded\n", .{});

    // Verify clone URL is in based-repo.json
    const content = try env.readFile("based-repo.json");
    defer env.allocator.free(content);

    try testing.expect(std.mem.indexOf(u8, content, "github.com/example/test") != null);
    std.debug.print("✓ Clone URL populated from origin\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:40:04 init --all-remotes includes all remotes" {
    var env = try TestEnv.init(testing.allocator, "test_proj_04");
    defer env.deinit();

    std.debug.print("\n=== Testing init --all-remotes ===\n", .{});
    try env.startAgent();

    // Initialize git repo
    try env.initGitRepo(true);

    // Add multiple remotes
    try env.addGitRemote("origin", "https://github.com/example/test.git");
    try env.addGitRemote("gitlab", "https://gitlab.com/example/test.git");
    std.debug.print("✓ Added multiple remotes\n", .{});

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Run init --all-remotes
    var init_result = try env.run(&.{ "git", "based", "init", "--all-remotes", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();
    std.debug.print("✓ Init --all-remotes succeeded\n", .{});

    // Verify both remotes are in based-repo.json
    const content = try env.readFile("based-repo.json");
    defer env.allocator.free(content);

    try testing.expect(std.mem.indexOf(u8, content, "github.com") != null);
    try testing.expect(std.mem.indexOf(u8, content, "gitlab.com") != null);
    std.debug.print("✓ All remotes included\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:40:05 publish broadcasts repo card" {
    var env = try TestEnv.init(testing.allocator, "test_proj_05");
    defer env.deinit();

    std.debug.print("\n=== Testing publish command ===\n", .{});
    try env.startAgent();

    // Initialize git repo
    try env.initGitRepo(true);

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Create based-repo.json
    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Publish
    std.debug.print("=== Publishing repo card ===\n", .{});
    var pub_result = try env.run(&.{ "git", "based", "publish" });
    defer pub_result.deinit();

    try pub_result.expectSuccess();
    try pub_result.expectOutput("Publishing repository card");
    try pub_result.expectOutput("Broadcast complete");
    std.debug.print("✓ Publish succeeded\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:40:06 release broadcasts to nostr" {
    var env = try TestEnv.init(testing.allocator, "test_proj_06");
    defer env.deinit();
    std.debug.print("\n=== Testing release command ===\n", .{});
    try env.startAgent();

    // Initialize git repo
    try env.initGitRepo(true);

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();
    try env.setActiveKey("dev");

    // Create based-repo.json
    var init_result = try env.run(&.{ "git", "based", "init", "--name", "Test", "--description", "Test" });
    defer init_result.deinit();
    try init_result.expectSuccess();

    // Make a commit
    try env.makeCommit("Initial release");

    // Create feature branch
    {
        var branch_result = try env.run(&.{ "git", "checkout", "-b", "feature/v1.0.0" });
        defer branch_result.deinit();
        try branch_result.expectSuccess();
    }

    // Make a change - use writeFile helper
    try env.writeFile("README.md", "# Test Project\n\nVersion 1.0.0\n");

    // Stage and commit
    {
        var add_result = try env.run(&.{ "git", "add", "README.md" });
        defer add_result.deinit();
        try add_result.expectSuccess();
    }

    {
        var commit_result = try env.run(&.{ "git", "commit", "-m", "Add README for v1.0.0" });
        defer commit_result.deinit();
        try commit_result.expectSuccess();
    }

    // Checkout master
    {
        var checkout_result = try env.run(&.{ "git", "checkout", "master" });
        defer checkout_result.deinit();
        try checkout_result.expectSuccess();
    }

    std.debug.print("=== Running release ===\n", .{});

    // Now release feature branch to master
    var rel_result = try env.run(&.{ "git", "based", "release", "master", "feature/v1.0.0", "v1.0.0", "-m", "First release" });
    defer rel_result.deinit();
    try rel_result.expectSuccess();
    try rel_result.expectOutput("Broadcasting release");
    try rel_result.expectOutput("Release v1.0.0 complete");

    std.debug.print("✓ Release broadcast succeeded\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:40:07 profile with minimal fields" {
    var env = try TestEnv.init(testing.allocator, "test_proj_07");
    defer env.deinit();

    std.debug.print("\n=== Testing profile with minimal fields ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Publish minimal profile
    var prof_result = try env.run(&.{ "git", "based", "profile" });
    defer prof_result.deinit();

    try prof_result.expectSuccess();
    try prof_result.expectOutput("Publishing profile");
    try prof_result.expectOutput("Event broadcast successfully");
    std.debug.print("✓ Minimal profile published\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:40:08 profile with all optional fields" {
    var env = try TestEnv.init(testing.allocator, "test_proj_08");
    defer env.deinit();

    std.debug.print("\n=== Testing profile with all fields ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Publish full profile
    var prof_result = try env.run(&.{
        "git",
        "based",
        "profile",
        "--username",
        "devuser",
        "--display-name",
        "Dev User",
        "--about",
        "A developer",
        "--website",
        "https://example.com",
    });
    defer prof_result.deinit();

    try prof_result.expectSuccess();
    try prof_result.expectOutput("Publishing profile");
    try prof_result.expectOutput("Event broadcast successfully");
    std.debug.print("✓ Full profile published\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}

test "cli:40:09 nip05 generates valid JSON" {
    var env = try TestEnv.init(testing.allocator, "test_proj_09");
    defer env.deinit();

    std.debug.print("\n=== Testing nip05 command ===\n", .{});
    try env.startAgent();

    // Generate key
    try env.sendSecureInput("testpin");
    try env.sendSecureInput("testpin");
    var gen_result = try env.run(&.{ "git", "based", "gen", "dev", "dev@example.com" });
    defer gen_result.deinit();
    try gen_result.expectSuccess();

    try env.setActiveKey("dev");

    // Generate NIP-05
    var nip05_result = try env.run(&.{ "git", "based", "nip05", "-d", "example.com", "-u", "dev" });
    defer nip05_result.deinit();

    try nip05_result.expectSuccess();
    try nip05_result.expectOutput("NIP-05 VERIFICATION SETUP");
    try nip05_result.expectOutput("dev@example.com");
    try nip05_result.expectOutput("\"names\"");
    try nip05_result.expectOutput("\"relays\"");
    std.debug.print("✓ NIP-05 JSON generated\n", .{});

    try env.stopAgent();
    std.debug.print("\n=== Test passed ===\n", .{});
}
