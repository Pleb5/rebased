// agent/daemon.zig - Agent daemon lifecycle management

const std = @import("std");
const builtin = @import("builtin");
const net = std.net;

const cutil = @import("cutil");
const Config = @import("config").Config;

const dispatch = @import("agent_dispatch");
const Client = @import("agent_client").Client;
const util = @import("agent_util");

var should_exit = std.atomic.Value(bool).init(false);

fn signalHandler(sig: c_int) callconv(.C) void {
    _ = sig;
    should_exit.store(true, .release);
}

pub const Daemon = struct {
    allocator: std.mem.Allocator,
    config: *Config,

    pub fn init(allocator: std.mem.Allocator, config: *Config) Daemon {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    pub fn isRunning(self: *const Daemon) bool {
        var client = Client.init(self.allocator, self.config) catch return false;
        defer client.deinit();

        // try to list keys - if this succeeds, agent is running
        _ = client.listKeys() catch return false;

        return true;
    }

    pub fn outputEnvVars(self: *const Daemon) !void {
        const env_path = try std.fs.path.join(self.allocator, &.{ self.config.based_dir, "agent.env" });
        defer self.allocator.free(env_path);
        const stdout = std.io.getStdOut().writer();
        const env_content = std.fs.cwd().readFileAlloc(self.allocator, env_path, 4096) catch {
            // Fallback if env file doesn't exist yet
            const socket_path = try self.config.socketPath();
            defer self.allocator.free(socket_path);
            try stdout.print("export SSH_AUTH_SOCK=\"{s}\"\nexport BASED_SOCK=\"{s}\"\nexport BASED_PID=\n", .{ socket_path, socket_path });
            return;
        };
        defer self.allocator.free(env_content);
        try stdout.writeAll(env_content);
    }

    fn checkRunningAndOutputEnv(self: *const Daemon) !bool {
        if (self.isRunning()) {
            try self.outputEnvVars();
            return true;
        }
        return false;
    }

    /// Write PID and environment variable files
    fn writePidAndEnvFiles(self: *const Daemon) !void {
        const my_pid = std.c.getpid();
        const pid_path = try std.fs.path.join(self.allocator, &.{ self.config.based_dir, "agent.pid" });
        defer self.allocator.free(pid_path);

        const pid_str = try std.fmt.allocPrint(self.allocator, "{d}\n", .{my_pid});
        defer self.allocator.free(pid_str);

        try std.fs.cwd().writeFile(.{ .sub_path = pid_path, .data = pid_str });

        const socket_path = try self.config.socketPath();
        defer self.allocator.free(socket_path);

        const env_path = try std.fs.path.join(self.allocator, &.{ self.config.based_dir, "agent.env" });
        defer self.allocator.free(env_path);

        const env_content = try std.fmt.allocPrint(
            self.allocator,
            "export SSH_AUTH_SOCK=\"{s}\"\nexport BASED_SOCK=\"{s}\"\nexport BASED_PID={s}",
            .{ socket_path, socket_path, pid_str },
        );
        defer self.allocator.free(env_content);

        try std.fs.cwd().writeFile(.{ .sub_path = env_path, .data = env_content });
    }

    pub fn start(self: *const Daemon) !u8 {
        if (try self.checkRunningAndOutputEnv()) {
            return 0;
        }
        const pid = try std.posix.fork();
        if (pid == 0) {
            // Child process - run the agent
            if (builtin.os.tag == .linux) {
                _ = std.os.linux.setsid();
            } else if (builtin.os.tag == .macos) {
                _ = try cutil.setSid();
            }

            // Fork again to prevent zombie
            const pid2 = try std.posix.fork();
            if (pid2 != 0) {
                std.process.exit(0);
            }

            // Second child - this is the actual daemon
            // Redirect stdin/stdout/stderr to /dev/null
            const devnull = try std.fs.openFileAbsolute("/dev/null", .{ .mode = .read_write });
            defer devnull.close();

            try std.posix.dup2(devnull.handle, std.posix.STDIN_FILENO);
            try std.posix.dup2(devnull.handle, std.posix.STDOUT_FILENO);
            try std.posix.dup2(devnull.handle, std.posix.STDERR_FILENO);

            // Write our PID and env files
            self.writePidAndEnvFiles() catch |err| {
                std.log.warn("Failed to write PID/env files: {}", .{err});
                std.process.exit(1);
            };

            std.log.info("Based agent started", .{});

            // Run agent server
            self.run() catch |err| {
                std.log.warn("Agent error: {}", .{err});
                std.process.exit(1);
            };

            std.process.exit(0);
        } else {
            // Parent process - wait for first child to exit
            _ = std.posix.waitpid(pid, 0);

            // Wait for daemon to initialize
            std.time.sleep(100 * std.time.ns_per_ms);

            // Wait up to 2 seconds for agent to be ready
            var attempts: usize = 0;
            while (attempts < 20) : (attempts += 1) {
                if (self.isRunning()) break;
                std.time.sleep(100 * std.time.ns_per_ms);
            }

            try self.outputEnvVars();
            return 0;
        }
    }

    pub fn startInForeground(self: *const Daemon) !u8 {
        if (try self.checkRunningAndOutputEnv()) {
            return 0;
        }
        std.log.info("Based agent started in foreground", .{});
        // Write our PID and env files (for compatibility with other commands)
        try self.writePidAndEnvFiles();

        // Run agent server directly (no forking, stdout/stderr stay connected)
        try self.run();
        return 0;
    }

    fn run(self: *const Daemon) !void {
        // Reset the exit flag
        should_exit.store(false, .release);

        // Set up signal handlers for graceful shutdown
        if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
            const act = std.posix.Sigaction{
                .handler = .{ .handler = signalHandler },
                .mask = std.posix.empty_sigset,
                .flags = 0,
            };
            std.posix.sigaction(std.posix.SIG.TERM, &act, null);
            std.posix.sigaction(std.posix.SIG.INT, &act, null);

            // Ignore SIGPIPE so we don't get kill by disconnecting clients
            const ignore_act = std.posix.Sigaction{
                .handler = .{ .handler = std.posix.SIG.IGN },
                .mask = std.posix.empty_sigset,
                .flags = 0,
            };
            std.posix.sigaction(std.posix.SIG.PIPE, &ignore_act, null);
        }

        var agent = try dispatch.Agent.init(self.allocator, self.config);
        defer agent.deinit();

        try agent.initKeyCache();

        // Create Unix socket listener
        const socket_path = try self.config.socketPath();
        defer self.config.allocator.free(socket_path);

        const addr = try net.Address.initUnix(socket_path);
        var server = try addr.listen(.{});
        defer server.deinit();
        defer std.fs.cwd().deleteFile(socket_path) catch {};

        const pid_path = try std.fs.path.join(
            self.allocator,
            &.{ self.config.based_dir, "agent.pid" },
        );
        defer self.allocator.free(pid_path);
        defer std.fs.cwd().deleteFile(pid_path) catch {};

        const env_path = try std.fs.path.join(
            self.allocator,
            &.{ self.config.based_dir, "agent.env" },
        );
        defer self.allocator.free(env_path);
        defer std.fs.cwd().deleteFile(env_path) catch {};

        const flags = try std.posix.fcntl(server.stream.handle, std.posix.F.GETFL, 0);
        _ = try std.posix.fcntl(
            server.stream.handle,
            std.posix.F.SETFL,
            flags | std.posix.SOCK.NONBLOCK,
        );
        // Accept connections and handle messages
        while (!should_exit.load(.acquire)) {
            const conn = server.accept() catch |err| {
                if (err == error.WouldBlock) {
                    // No connection available, sleep briefly and check should_exit
                    std.time.sleep(100 * std.time.ns_per_ms);
                    continue;
                }
                // If interrupted by signal, check should_exit and continue/break
                if (err == error.ConnectionAborted or err == error.OperationCanceled) {
                    continue;
                }
                std.log.warn("Accept error: {}", .{err});
                continue;
            };

            // If we got a connection, handle it
            self.handleConnection(&agent, conn) catch |err| {
                std.log.warn("Connection error: {}", .{err});
            };

            // Check should_exit after each connection
            if (should_exit.load(.acquire)) {
                break;
            }
        }

        std.log.info("Daemon shutting down gracefully", .{});
    }

    fn handleConnection(
        self: *const Daemon,
        agent: *dispatch.Agent,
        conn: net.Server.Connection,
    ) !void {
        _ = self;
        defer conn.stream.close();
        while (true) {
            const msg_bytes = util.recv(conn.stream, agent.workspace.recv) catch |err| {
                if (err == error.EndOfStream) return;
                if (err == error.IncompleteFrame) return;
                return err;
            };
            const response = agent.handleMessage(msg_bytes) catch |err|
                try agent.handleError(err);
            try util.send(conn.stream, response);
            agent.workspace.clear();
        }
    }

    pub fn stop(self: *const Daemon) !void {
        const pid_path = try std.fs.path.join(self.allocator, &.{ self.config.based_dir, "agent.pid" });
        defer self.allocator.free(pid_path);

        const socket_path = try self.config.socketPath();
        defer self.allocator.free(socket_path);

        const pid_bytes = std.fs.cwd().readFileAlloc(self.allocator, pid_path, 64) catch |err| switch (err) {
            error.FileNotFound => {
                return;
            },
            else => return err,
        };

        defer self.allocator.free(pid_bytes);

        const pid_str = std.mem.trim(u8, pid_bytes, " \n\r\t");
        const pid = std.fmt.parseInt(std.posix.pid_t, pid_str, 10) catch |err| {
            std.log.warn("Invalid PID in file: {s} ({})", .{ pid_str, err });
            return err;
        };

        // 2. Check if process is actually alive (very important!)
        std.posix.kill(pid, 0) catch |err| switch (err) {
            error.ProcessNotFound => {
                // Stale pidfile → clean up and consider done
                std.fs.cwd().deleteFile(pid_path) catch {};
                std.log.info("Process already gone, cleaned stale pidfile", .{});
                return;
            },
            else => return err, // real permission or other error
        };

        // 3. Send graceful termination signal
        std.posix.kill(pid, std.posix.SIG.TERM) catch |err| switch (err) {
            error.ProcessNotFound => return, // raced away meanwhile
            else => {
                std.log.warn("Failed to send SIGTERM to pid {}: {}", .{ pid, err });
                return err;
            },
        };

        std.log.info("Sent SIGTERM to agent (pid {})", .{pid});

        // 4. Give it reasonable time to shut down cleanly
        //    (adjust based on how long your agent normally needs)
        std.time.sleep(2 * std.time.ns_per_s);

        std.posix.kill(pid, 0) catch {
            // Still alive after timeout → escalate (rarely needed)
            std.log.warn("Agent did not exit after 2s, sending SIGKILL", .{});
            std.posix.kill(pid, std.posix.SIG.KILL) catch {};
            std.time.sleep(300 * std.time.ns_per_ms);
        };

        // 6. Best-effort cleanup
        std.fs.cwd().deleteFile(pid_path) catch {};
        std.fs.cwd().deleteFile(socket_path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => std.log.warn("Could not remove socket: {}", .{err}),
        };

        std.log.info("Agent stop sequence completed", .{});
    }
};
