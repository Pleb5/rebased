const std = @import("std");
const builtin = @import("builtin");
const fs = std.fs;
const mem = std.mem;

pub const SecureInput = struct {
    tty_path: []const u8,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) !SecureInput {
        return .{
            .tty_path = try allocator.dupe(u8, "/dev/tty"),
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *SecureInput) void {
        self.allocator.free(self.tty_path);
    }

    pub fn setTty(self: *SecureInput, new_path: []const u8) !void {
        const new_copy = try self.allocator.dupe(u8, new_path);
        self.allocator.free(self.tty_path);
        self.tty_path = new_copy;
    }

    /// Read secure input directly into the provided buffer
    /// Returns a slice of the buffer containing the actual input
    pub fn getInput(self: *SecureInput, prompt: []const u8, buffer: []u8) ![]u8 {
        // Zero the buffer first for security
        @memset(buffer, 0);

        // Try direct TTY input first (most secure)
        if (try self.tryDirectTtyInput(prompt, buffer)) |result| {
            return result;
        }
        // Try SSH_ASKPASS fallback
        if (self.trySshAskpass(prompt, buffer)) |result| {
            return result;
        }

        // Try pinentry fallback
        if (self.tryPinentry(prompt, buffer)) |result| {
            return result;
        }

        // Last resort: stdin with visible input (warn user)
        return self.fallbackToStdin(prompt, buffer);
    }

    fn tryDirectTtyInput(self: *SecureInput, prompt: []const u8, buffer: []u8) !?[]u8 {
        if (builtin.os.tag != .linux and builtin.os.tag != .macos)
            return null;

        const tty = fs.openFileAbsolute(self.tty_path, .{ .mode = .read_write }) catch
            return null;

        defer tty.close();

        const fd = tty.handle;
        var termios = std.posix.tcgetattr(fd) catch return null;
        const orig_lflag = termios.lflag;

        // Disable echo
        if (builtin.os.tag == .linux) {
            const ECHO = 0o000010;
            var lflag_int = @as(u32, @bitCast(termios.lflag));
            lflag_int &= ~@as(u32, ECHO);
            termios.lflag = @bitCast(lflag_int);
            std.posix.tcsetattr(fd, .NOW, termios) catch return null;
        } else if (builtin.os.tag == .macos) {
            const ECHO = 0x00000008;
            var lflag_int = @as(u64, @bitCast(termios.lflag));
            lflag_int &= ~@as(u64, ECHO);
            termios.lflag = @bitCast(lflag_int);
            std.posix.tcsetattr(fd, .NOW, termios) catch return null;
        }

        // Ensure echo is restored
        defer {
            termios.lflag = orig_lflag;
            std.posix.tcsetattr(fd, .NOW, termios) catch {};
        }

        tty.writeAll(prompt) catch return null;

        // Poll with 15 second timeout
        var poll_fd = [_]std.posix.pollfd{
            .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            },
        };

        const timeout_ms = 15000;
        const ready = std.posix.poll(&poll_fd, timeout_ms) catch return null;

        if (ready == 0) {
            return error.SecureInputTimeout;
            //tty.writeAll("\n") catch {};
            //return null;
        }

        const bytes_read = tty.read(buffer) catch return null;
        tty.writeAll("\n") catch {};

        if (bytes_read >= buffer.len) {
            return null;
        }
        return buffer[0..bytes_read];
    }

    fn trySshAskpass(self: *SecureInput, prompt: []const u8, buffer: []u8) ?[]u8 {
        _ = self;

        const ssh_askpass = std.process.getEnvVarOwned(
            std.heap.page_allocator,
            "SSH_ASKPASS",
        ) catch return null;
        defer std.heap.page_allocator.free(ssh_askpass);

        // Check if DISPLAY is set (required for SSH_ASKPASS)
        const display = std.process.getEnvVarOwned(
            std.heap.page_allocator,
            "DISPLAY",
        ) catch return null;
        defer std.heap.page_allocator.free(display);

        var child = std.process.Child.init(
            &[_][]const u8{ ssh_askpass, prompt },
            std.heap.page_allocator,
        );
        child.stdout_behavior = .Pipe;
        child.stderr_behavior = .Ignore;

        child.spawn() catch return null;

        const stdout = child.stdout.?;
        const bytes_read = stdout.read(buffer) catch {
            _ = child.wait() catch {};
            return null;
        };

        const term_status = child.wait() catch return null;
        if (term_status != .Exited or term_status.Exited != 0) {
            return null;
        }

        if (bytes_read >= buffer.len) {
            return null;
        }

        return buffer[0..bytes_read];
    }

    fn tryPinentry(self: *SecureInput, prompt: []const u8, buffer: []u8) ?[]u8 {
        const pinentry_paths = [_][]const u8{
            "/usr/bin/pinentry",
            "/usr/local/bin/pinentry",
            "/opt/homebrew/bin/pinentry",
            "pinentry",
        };
        for (pinentry_paths) |pinentry_path| {
            if (self.tryPinentryPath(pinentry_path, prompt, buffer)) |result| {
                return result;
            }
        }
        return null;
    }

    fn tryPinentryPath(self: *SecureInput, pinentry_path: []const u8, prompt: []const u8, buffer: []u8) ?[]u8 {
        _ = self;

        var child = std.process.Child.init(
            &[_][]const u8{pinentry_path},
            std.heap.page_allocator,
        );
        child.stdin_behavior = .Pipe;
        child.stdout_behavior = .Pipe;
        child.stderr_behavior = .Ignore;

        child.spawn() catch return null;

        const stdin = child.stdin.?;
        const stdout = child.stdout.?;

        // Send pinentry commands
        const commands = [_][]const u8{
            "SETPROMPT ",
            prompt,
            "\nGETPIN\n",
        };

        for (commands) |cmd| {
            stdin.writeAll(cmd) catch {
                _ = child.kill() catch {};
                return null;
            };
        }

        // Read response
        var response_buf: [512]u8 = undefined;
        const response_len = stdout.read(&response_buf) catch {
            _ = child.kill() catch {};
            return null;
        };

        _ = child.wait() catch return null;

        // Parse pinentry response (format: "D <data>\nOK\n")
        const response = response_buf[0..response_len];
        if (!mem.startsWith(u8, response, "D ")) {
            return null;
        }

        const data_start = 2; // Skip "D "
        const data_end = mem.indexOf(u8, response[data_start..], "\n") orelse return null;
        const data_len = data_end;

        if (data_len >= buffer.len) {
            return null;
        }

        @memcpy(buffer[0..data_len], response[data_start..][0..data_len]);
        return buffer[0..data_len];
    }

    fn fallbackToStdin(self: *SecureInput, prompt: []const u8, buffer: []u8) ![]u8 {
        _ = self;

        const stderr = std.io.getStdErr().writer();
        const stdin = std.io.getStdIn();

        try stderr.writeAll("WARNING: Cannot disable echo - input will be visible!\n");
        try stderr.writeAll(prompt);

        const bytes_read = try stdin.read(buffer);
        if (bytes_read >= buffer.len) {
            return error.InputTooLong;
        }

        return buffer[0..bytes_read];
    }

    /// Write output to the TTY (for displaying secrets like nsec)
    pub fn writeOutput(self: *SecureInput, data: []const u8) !void {
        const tty = try fs.openFileAbsolute(self.tty_path, .{ .mode = .read_write });
        defer tty.close();
        try tty.writeAll(data);
    }
};
