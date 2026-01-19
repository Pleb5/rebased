const std = @import("std");
const testing = std.testing;
const TestPty = @import("../testpty.zig").TestPty;
const based = @import("based");
const log = based.log;

/// Test environment for CLI tests - manages isolated test directory, agent lifecycle, and command execution
pub const TestEnv = struct {
    allocator: std.mem.Allocator,
    test_dir_path: []const u8,
    based_dir: []const u8,
    pty: *TestPty,
    agent: ?std.process.Child,
    env_map: std.process.EnvMap,

    /// Create and initialize a test environment
    pub fn init(allocator: std.mem.Allocator, name: []const u8) !TestEnv {
        try log.setFile("/tmp/smokelog");
        std.log.info("=== Creating test environment: {s} ===", .{name});

        // Get the actual path to zig-out/bin
        const build_dir = try std.fs.cwd().realpathAlloc(allocator, "zig-out/bin");
        defer allocator.free(build_dir);
        std.log.info("Build directory: {s}", .{build_dir});

        // Create isolated test directory under /tmp
        const test_dir_name = try std.fmt.allocPrint(allocator, "/tmp/rebased-tests/{s}", .{name});
        defer allocator.free(test_dir_name);

        // Ensure parent directory exists
        try std.fs.cwd().makePath("/tmp/rebased-tests");

        // Remove old test dir if it exists, then create fresh
        std.fs.cwd().deleteTree(test_dir_name) catch {};
        var test_dir = try std.fs.cwd().makeOpenPath(test_dir_name, .{});
        test_dir.close();

        const test_dir_path = try std.fs.cwd().realpathAlloc(allocator, test_dir_name);
        errdefer allocator.free(test_dir_path);
        std.log.info("Test directory: {s}", .{test_dir_path});

        const based_dir = try std.fmt.allocPrint(allocator, "{s}/.based", .{test_dir_path});
        errdefer allocator.free(based_dir);
        try std.fs.cwd().makePath(based_dir);
        std.log.info("Based directory: {s}", .{based_dir});

        // Create PTY for secure input
        const pty = try allocator.create(TestPty);
        errdefer allocator.destroy(pty);
        pty.* = try TestPty.create(allocator);
        errdefer pty.destroy();
        std.log.info("PTY slave path: {s}", .{pty.slave_path});

        // Setup environment with absolute path to build directory
        var env_map = std.process.EnvMap.init(allocator);
        errdefer env_map.deinit();

        const path = try std.fmt.allocPrint(allocator, "{s}:/usr/local/bin:/usr/bin:/bin", .{build_dir});
        defer allocator.free(path);

        try env_map.put("HOME", test_dir_path);
        try env_map.put("PATH", path);
        try env_map.put("TERM", "xterm");
        try env_map.put("TTY", pty.slave_path);

        // Create test config with nostr_test_mode = true
        const config_path = try std.fmt.allocPrint(allocator, "{s}/config.toml", .{based_dir});
        defer allocator.free(config_path);

        const config_content =
            \\[relays]
            \\write = ["wss://relay.damus.io"]
            \\
            \\[blossom]
            \\endpoints = ["https://blossom.yakihonne.com/media"]
            \\
            \\[agent]
            \\cache_size = 10
            \\disuse_timeout_secs = 3600
            \\maximum_timeout_secs = 28800
            \\
            \\[settings]
            \\nostr_test_mode = true
            \\
        ;

        const config_file = try std.fs.cwd().createFile(config_path, .{});
        defer config_file.close();
        try config_file.writeAll(config_content);
        std.log.info("Created config at {s}", .{config_path});

        return TestEnv{
            .allocator = allocator,
            .test_dir_path = test_dir_path,
            .based_dir = based_dir,
            .pty = pty,
            .agent = null,
            .env_map = env_map,
        };
    }

    /// Cleanup test environment
    pub fn deinit(self: *TestEnv) void {
        std.log.info("=== Cleaning up test environment ===", .{});

        // Stop agent if running
        self.stopAgent() catch {};

        self.pty.destroy();
        self.allocator.destroy(self.pty);
        self.env_map.deinit();

        // Delete test directory - now it's under /tmp
        std.fs.cwd().deleteTree(self.test_dir_path) catch {};

        self.allocator.free(self.based_dir);
        self.allocator.free(self.test_dir_path);
    }

    /// Start the based-agent daemon
    pub fn startAgent(self: *TestEnv) !void {
        std.log.info("=== Starting agent ===", .{});
        if (self.agent != null) return error.AgentAlreadyRunning;

        // Start the agent daemon
        std.log.info("Spawning: git-based agent", .{});
        var agent = std.process.Child.init(&.{ "git-based", "agent" }, self.allocator);
        agent.env_map = &self.env_map;
        agent.stdin_behavior = .Ignore;
        agent.stdout_behavior = .Pipe;
        agent.stderr_behavior = .Pipe;
        try agent.spawn();
        std.log.info("Agent spawned, PID: {d}", .{agent.id});

        self.agent = agent;

        // Wait for agent socket to be created
        const sock_path = try std.fmt.allocPrint(self.allocator, "{s}/agent.sock", .{self.based_dir});
        defer self.allocator.free(sock_path);
        std.log.info("Waiting for socket at: {s}", .{sock_path});

        var retries: u8 = 0;
        while (retries < 50) : (retries += 1) {
            std.fs.cwd().access(sock_path, .{}) catch {
                std.time.sleep(100 * std.time.ns_per_ms);
                continue;
            };
            std.log.info("Socket exists!", .{});

            // Now tell the agent to use our PTY for secure input
            std.log.info("Configuring PTY with tty-update", .{});
            var tty_result = try self.run(&.{ "git-based", "agent", "tty-update", self.pty.slave_path });
            defer tty_result.deinit();
            std.log.info("tty-update result: exit={d}", .{tty_result.exit_code});

            return; // Success!
        }

        std.log.err("Agent failed to create socket after 5 seconds", .{});

        // Agent didn't create socket - try to get output
        var stdout_buf: [4096]u8 = undefined;
        var stderr_buf: [4096]u8 = undefined;

        const stdout_len = if (self.agent.?.stdout) |*out|
            out.read(&stdout_buf) catch 0
        else
            0;

        const stderr_len = if (self.agent.?.stderr) |*err_stream|
            err_stream.read(&stderr_buf) catch 0
        else
            0;

        std.debug.print("Agent failed to start (no socket after 5 seconds)\n", .{});

        const wait_result = self.agent.?.wait() catch null;
        if (wait_result) |term| {
            std.debug.print("Agent exited with: {}\n", .{term});
            std.log.err("Agent exited with: {}", .{term});
        } else {
            std.debug.print("Agent still running but no socket\n", .{});
            std.log.err("Agent still running but no socket", .{});
        }

        if (stdout_len > 0) {
            std.debug.print("stdout: {s}\n", .{stdout_buf[0..stdout_len]});
            std.log.err("stdout: {s}", .{stdout_buf[0..stdout_len]});
        }
        if (stderr_len > 0) {
            std.debug.print("stderr: {s}\n", .{stderr_buf[0..stderr_len]});
            std.log.err("stderr: {s}", .{stderr_buf[0..stderr_len]});
        }

        _ = self.agent.?.kill() catch {};

        return error.AgentStartFailed;
    }

    /// Stop the agent daemon
    pub fn stopAgent(self: *TestEnv) !void {
        if (self.agent == null) return;

        std.log.info("=== Stopping agent ===", .{});

        // Try graceful shutdown first
        var shutdown_result = self.run(&.{ "kill", "\"$(cat ~/.based/agent.pid)\"" }) catch |err| blk: {
            std.log.err("Shutdown command failed: {}", .{err});
            std.debug.print("Shutdown command failed: {}\n", .{err});
            break :blk null;
        };
        if (shutdown_result) |*result| {
            result.deinit();
        }

        std.time.sleep(500 * std.time.ns_per_ms);

        // Kill if still running
        _ = self.agent.?.kill() catch {};
        _ = try self.agent.?.wait();

        self.agent = null;
        std.log.info("Agent stopped", .{});
    }

    /// Run a command and return the result
    pub fn run(self: *TestEnv, argv: []const []const u8) !CommandResult {
        // Clear error return trace before running command
        if (@import("builtin").is_test) {
            if (@errorReturnTrace()) |trace| {
                trace.index = 0;
            }
        }

        std.debug.print("Running command: {s}\n", .{argv});
        const result = try std.process.Child.run(.{
            .allocator = self.allocator,
            .argv = argv,
            .env_map = &self.env_map,
            .cwd = self.test_dir_path,
        });

        std.debug.print("Command finished: exit={d}, stdout_len={d}, stderr_len={d}\n", .{
            if (result.term == .Exited) result.term.Exited else 1,
            result.stdout.len,
            result.stderr.len,
        });

        return CommandResult{
            .allocator = self.allocator,
            .stdout = result.stdout,
            .stderr = result.stderr,
            .exit_code = if (result.term == .Exited) result.term.Exited else 1,
        };
    }

    /// Send secure input (like PINs) via the PTY
    pub fn sendSecureInput(self: *TestEnv, input: []const u8) !void {
        std.log.info("Sending secure input: {s}", .{input});
        try self.pty.writeInput(input);
    }

    /// Set the active key
    pub fn setActiveKey(self: *TestEnv, name: []const u8) !void {
        std.log.info("Setting active key: {s}", .{name});
        try self.env_map.put("BASED_ACTIVE", name);
    }

    /// Check if a file exists
    pub fn fileExists(self: *TestEnv, path: []const u8) bool {
        const full_path = std.fs.path.resolve(self.allocator, &.{ self.test_dir_path, path }) catch return false;
        defer self.allocator.free(full_path);
        std.fs.cwd().access(full_path, .{}) catch return false;
        return true;
    }

    /// Read a file's contents
    pub fn readFile(self: *TestEnv, path: []const u8) ![]const u8 {
        const full_path = try std.fs.path.resolve(self.allocator, &.{ self.test_dir_path, path });
        defer self.allocator.free(full_path);
        return try std.fs.cwd().readFileAlloc(self.allocator, full_path, 10 * 1024 * 1024);
    }

    /// Write a file's contents
    pub fn writeFile(self: *TestEnv, path: []const u8, content: []const u8) !void {
        const full_path = try std.fs.path.resolve(self.allocator, &.{ self.test_dir_path, path });
        defer self.allocator.free(full_path);

        const file = try std.fs.cwd().createFile(full_path, .{});
        defer file.close();
        try file.writeAll(content);
    }

    /// Write binary data to a file
    pub fn writeBinaryFile(self: *TestEnv, path: []const u8, data: []const u8) !void {
        try self.writeFile(path, data);
    }

    /// Get path to a key file
    pub fn keyPath(self: *TestEnv, name: []const u8) ![]const u8 {
        return try std.fmt.allocPrint(self.allocator, "{s}/{s}.dat", .{ self.based_dir, name });
    }

    /// Get path to agent socket
    pub fn socketPath(self: *TestEnv) ![]const u8 {
        return try std.fmt.allocPrint(self.allocator, "{s}/agent.sock", .{self.based_dir});
    }

    // ========================================================================
    // Git Helper Functions
    // ========================================================================

    /// Initialize a git repository
    pub fn initGitRepo(self: *TestEnv, use_master: bool) !void {
        std.log.info("Initializing git repo (master={any})", .{use_master});

        if (use_master) {
            var result = try self.run(&.{ "git", "init", "-b", "master" });
            defer result.deinit();
            try result.expectSuccess();
        } else {
            var result = try self.run(&.{ "git", "init" });
            defer result.deinit();
            try result.expectSuccess();
        }

        // Configure git user for commits
        var name_result = try self.run(&.{ "git", "config", "user.name", "Test User" });
        defer name_result.deinit();
        try name_result.expectSuccess();

        var email_result = try self.run(&.{ "git", "config", "user.email", "test@example.com" });
        defer email_result.deinit();
        try email_result.expectSuccess();
    }

    /// Add a git remote
    pub fn addGitRemote(self: *TestEnv, name: []const u8, url: []const u8) !void {
        std.log.info("Adding git remote: {s} = {s}", .{ name, url });

        var result = try self.run(&.{ "git", "remote", "add", name, url });
        defer result.deinit();
        try result.expectSuccess();
    }

    /// Create a commit
    pub fn makeCommit(self: *TestEnv, message: []const u8) !void {
        std.log.info("Creating commit: {s}", .{message});

        // Create or touch a file to have something to commit
        const test_file = "test.txt";
        const content = try std.fmt.allocPrint(self.allocator, "commit: {s}\n", .{message});
        defer self.allocator.free(content);
        try self.writeFile(test_file, content);

        var add_result = try self.run(&.{ "git", "add", test_file });
        defer add_result.deinit();
        try add_result.expectSuccess();

        var commit_result = try self.run(&.{ "git", "commit", "-m", message });
        defer commit_result.deinit();
        try commit_result.expectSuccess();
    }

    /// Create a git tag
    pub fn createTag(self: *TestEnv, name: []const u8, message: []const u8) !void {
        std.log.info("Creating tag: {s}", .{name});

        var result = try self.run(&.{ "git", "tag", "-s", name, "-m", message });
        defer result.deinit();
        try result.expectSuccess();
    }

    /// Create a git branch
    pub fn createBranch(self: *TestEnv, name: []const u8) !void {
        std.log.info("Creating branch: {s}", .{name});

        var result = try self.run(&.{ "git", "branch", name });
        defer result.deinit();
        try result.expectSuccess();
    }

    /// Checkout a git ref
    pub fn checkout(self: *TestEnv, ref: []const u8) !void {
        std.log.info("Checking out: {s}", .{ref});

        var result = try self.run(&.{ "git", "checkout", ref });
        defer result.deinit();
        try result.expectSuccess();
    }

    /// Get git log output
    pub fn getGitLog(self: *TestEnv) ![]const u8 {
        std.log.info("Getting git log", .{});

        var result = try self.run(&.{ "git", "log", "--oneline", "--all", "--decorate" });
        defer result.deinit();
        try result.expectSuccess();

        return try self.allocator.dupe(u8, result.stdout);
    }

    /// Read and parse based-repo.json
    pub fn readRepoJson(self: *TestEnv) ![]const u8 {
        return try self.readFile("based-repo.json");
    }

    /// Read config.toml
    pub fn readConfig(self: *TestEnv) ![]const u8 {
        const config_path = try std.fmt.allocPrint(self.allocator, ".based/config.toml", .{});
        defer self.allocator.free(config_path);
        return try self.readFile(config_path);
    }

    /// Write config.toml
    pub fn writeConfig(self: *TestEnv, content: []const u8) !void {
        const config_path = try std.fmt.allocPrint(self.allocator, ".based/config.toml", .{});
        defer self.allocator.free(config_path);
        try self.writeFile(config_path, content);
    }

    /// Corrupt a key file (for error testing)
    pub fn corruptKeyFile(self: *TestEnv, name: []const u8) !void {
        const path = try self.keyPath(name);
        defer self.allocator.free(path);

        const file = try std.fs.cwd().createFile(path, .{});
        defer file.close();
        try file.writeAll("CORRUPTED DATA");
    }

    /// Lock the agent to clear key cache
    pub fn lockAgent(self: *TestEnv) !void {
        std.log.info("Locking agent to clear key cache", .{});
        var result = try self.run(&.{ "git", "based", "lock" });
        defer result.deinit();
        try result.expectSuccess();
    }
};

/// Result from running a command
pub const CommandResult = struct {
    allocator: std.mem.Allocator,
    stdout: []const u8,
    stderr: []const u8,
    exit_code: u8,

    pub fn deinit(self: *CommandResult) void {
        self.allocator.free(self.stdout);
        self.allocator.free(self.stderr);
    }

    /// Check if command succeeded
    pub fn succeeded(self: *const CommandResult) bool {
        return self.exit_code == 0;
    }

    /// Check if stdout contains a string
    pub fn stdoutContains(self: *const CommandResult, needle: []const u8) bool {
        return std.mem.indexOf(u8, self.stdout, needle) != null;
    }

    /// Check if stderr contains a string
    pub fn stderrContains(self: *const CommandResult, needle: []const u8) bool {
        return std.mem.indexOf(u8, self.stderr, needle) != null;
    }

    /// Check if either stdout or stderr contains a string
    pub fn outputContains(self: *const CommandResult, needle: []const u8) bool {
        return self.stdoutContains(needle) or self.stderrContains(needle);
    }

    /// Assert command succeeded
    pub fn expectSuccess(self: *const CommandResult) !void {
        if (std.mem.indexOf(u8, self.stderr, "memory address") != null) {
            std.debug.print("Memory leak detected!\n", .{});
            std.debug.print("stderr: {s}\n", .{self.stderr});
            return error.MemoryLeak;
        }
        if (!self.succeeded()) {
            std.debug.print("Command failed with exit code {d}\n", .{self.exit_code});
            std.debug.print("stdout: {s}\n", .{self.stdout});
            std.debug.print("stderr: {s}\n", .{self.stderr});
            return error.CommandFailed;
        }
    }

    /// Assert command failed
    pub fn expectFailure(self: *const CommandResult) !void {
        if (std.mem.indexOf(u8, self.stderr, "memory address") != null) {
            std.debug.print("Memory leak detected!\n", .{});
            std.debug.print("stderr: {s}\n", .{self.stderr});
            return error.MemoryLeak;
        }
        if (self.succeeded()) {
            std.debug.print("Expected command to fail but it succeeded\n", .{});
            std.debug.print("exit: {d}\n", .{self.exit_code});
            std.debug.print("stdout: {s}\n", .{self.stdout});
            std.debug.print("stderr: {s}\n", .{self.stderr});
            return error.UnexpectedSuccess;
        }
    }

    /// Assert output contains string
    pub fn expectOutput(self: *const CommandResult, needle: []const u8) !void {
        if (!self.outputContains(needle)) {
            std.debug.print("Expected output to contain: {s}\n", .{needle});
            std.debug.print("stdout: {s}\n", .{self.stdout});
            std.debug.print("stderr: {s}\n", .{self.stderr});
            return error.OutputMismatch;
        }
    }

    /// Assert output does NOT contain string
    pub fn expectNoOutput(self: *const CommandResult, needle: []const u8) !void {
        if (self.outputContains(needle)) {
            std.debug.print("Expected output to NOT contain: {s}\n", .{needle});
            std.debug.print("stdout: {s}\n", .{self.stdout});
            std.debug.print("stderr: {s}\n", .{self.stderr});
            return error.UnexpectedOutput;
        }
    }
};
