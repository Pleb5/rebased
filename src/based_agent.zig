// Based SSH Agent - Drop-in replacement for ssh-agent
//
// Agent daemon that manages SSH keys using Based's secure KeyStore.
// Keys are loaded from ~/.based/ directory based on public key lookups.

const std = @import("std");
const builtin = @import("builtin");
const net = std.net;
const fs = std.fs;
const mem = std.mem;
const posix = std.posix;

const KeyStore = @import("keystore.zig").KeyStore;
const ssh = @import("ssh.zig");
const protocol = @import("based_agent_protocol.zig");

extern "c" fn setsid() std.c.pid_t;

pub fn setSid() !std.posix.pid_t {
    const rc = setsid();
    switch (std.posix.errno(rc)) {
        .SUCCESS => return @intCast(rc),
        .PERM => return error.PermissionDenied,
        else => |err| return std.posix.unexpectedErrno(err),
    }
}

pub const Agent = struct {
    allocator: mem.Allocator,
    socket_path: []const u8,
    server: net.Server,
    cache: KeyCache,
    workspace: protocol.ProtocolWorkspace,
    running: bool,
    pin_tty: ?[]const u8,
    active_identity: ?[]const u8,

    pub const KeyCache = struct {
        entries: std.StringHashMap(*CachedKey),
        allocator: mem.Allocator,

        const CachedKey = struct {
            name: []const u8,
            store: *KeyStore,
            last_used: i64,
        };

        pub fn init(allocator: mem.Allocator) KeyCache {
            return .{
                .entries = std.StringHashMap(*CachedKey).init(allocator),
                .allocator = allocator,
            };
        }

        pub fn deinit(self: *KeyCache) void {
            var iter = self.entries.iterator();
            while (iter.next()) |entry| {
                entry.value_ptr.*.store.destroy();
                self.allocator.free(entry.value_ptr.*.name);
                self.allocator.destroy(entry.value_ptr.*);
            }
            self.entries.deinit();
        }

        pub fn get(self: *KeyCache, name: []const u8) ?*KeyStore {
            if (self.entries.get(name)) |cached| {
                cached.last_used = std.time.timestamp();
                return cached.store;
            }
            return null;
        }

        pub fn put(self: *KeyCache, name: []const u8, store: *KeyStore) !void {
            if (self.entries.count() >= 3) {
                try self.evictOldest();
            }

            const cached = try self.allocator.create(CachedKey);
            cached.* = .{
                .name = try self.allocator.dupe(u8, name),
                .store = store,
                .last_used = std.time.timestamp(),
            };

            try self.entries.put(cached.name, cached);
        }

        fn evictOldest(self: *KeyCache) !void {
            var oldest: ?*CachedKey = null;
            var oldest_time: i64 = std.math.maxInt(i64);

            var iter = self.entries.iterator();
            while (iter.next()) |entry| {
                if (entry.value_ptr.*.last_used < oldest_time) {
                    oldest_time = entry.value_ptr.*.last_used;
                    oldest = entry.value_ptr.*;
                }
            }

            if (oldest) |old| {
                _ = self.entries.remove(old.name);
                old.store.destroy();
                self.allocator.free(old.name);
                self.allocator.destroy(old);
            }
        }
    };

    pub fn init(allocator: mem.Allocator, socket_path: []const u8, capture_tty: bool) !Agent {
        const addr = try net.Address.initUnix(socket_path);
        const server = try addr.listen(.{});

        var pin_tty: ?[]const u8 = null;
        if (capture_tty) {
            pin_tty = getCurrentTTY(allocator) catch null;
        }

        return .{
            .allocator = allocator,
            .socket_path = socket_path,
            .server = server,
            .cache = KeyCache.init(allocator),
            .workspace = protocol.ProtocolWorkspace.init(),
            .running = true,
            .pin_tty = pin_tty,
            .active_identity = null,
        };
    }

    pub fn deinit(self: *Agent) void {
        self.cache.deinit();
        self.server.deinit();
        if (self.pin_tty) |tty| {
            self.allocator.free(tty);
        }
        fs.cwd().deleteFile(self.socket_path) catch {};
    }

    pub fn run(self: *Agent) !void {
        while (self.running) {
            const conn = self.server.accept() catch |err| {
                std.debug.print("Accept error: {}\n", .{err});
                continue;
            };

            self.handleClient(conn) catch |err| {
                std.debug.print("Client error: {}\n", .{err});
            };
        }
    }

    fn handleClient(self: *Agent, conn: net.Server.Connection) !void {
        defer conn.stream.close();

        // Open debug log file
        const debug_file = try fs.cwd().createFile("/tmp/based-agent-debug.log", .{ .truncate = false });
        defer debug_file.close();
        try debug_file.seekFromEnd(0); // Append
        const debug = debug_file.writer();

        try debug.print("\n=== New client connection ===\n", .{});

        var buf: [8192]u8 = undefined;

        while (self.running) {
            const len_bytes = conn.stream.readAll(buf[0..4]) catch |err| {
                try debug.print("Read error: {}\n", .{err});
                if (err == error.EndOfStream) return;
                return err;
            };
            if (len_bytes != 4) return;

            const msg_len = mem.readInt(u32, buf[0..4], .big);
            try debug.print("Received message length: {d}\n", .{msg_len});

            if (msg_len > buf.len - 4) return error.MessageTooLarge;

            const msg_bytes = try conn.stream.readAll(buf[4 .. 4 + msg_len]);
            if (msg_bytes != msg_len) return error.IncompleteMessage;

            const msg_type = buf[4];
            const msg_data = buf[5 .. 4 + msg_len];

            try debug.print("Message type: {d}, data length: {d}\n", .{ msg_type, msg_data.len });

            const response = try self.handleMessage(msg_type, msg_data);

            if (response) |r| {
                try debug.print("Sending response: {d} bytes\n", .{r.len});
                try debug.print("First 16 bytes: {any}\n", .{r[0..@min(16, r.len)]});
                try conn.stream.writeAll(r);
                try debug.print("Response sent successfully\n", .{});
            } else {
                try debug.print("No response to send\n", .{});
            }
        }
    }

    fn handleMessage(self: *Agent, msg_type: u8, data: []const u8) !?[]u8 {
        return switch (msg_type) {
            protocol.SSH_AGENTC_REQUEST_IDENTITIES => try self.handleRequestIdentities(),
            protocol.SSH_AGENTC_SIGN_REQUEST => try self.handleSignRequest(data),
            protocol.BASED_AGENTC_TTY_UPDATE => try self.handleTtyUpdate(data),
            else => try protocol.buildFailureResponse(&self.workspace.data),
        };
    }

    fn handleTtyUpdate(self: *Agent, data: []const u8) ![]u8 {
        // Parse the data: first line is TTY, second line is identity (optional)
        var lines = mem.splitScalar(u8, data, '\n');

        const tty_line = lines.next() orelse "";
        const tty_path = mem.trim(u8, tty_line, &std.ascii.whitespace);

        // Update TTY
        if (self.pin_tty) |old| {
            self.allocator.free(old);
        }

        if (tty_path.len > 0) {
            self.pin_tty = try self.allocator.dupe(u8, tty_path);
            std.debug.print("Updated PIN TTY to: {s}\n", .{tty_path});
        } else {
            self.pin_tty = null;
        }

        // Update active identity
        if (self.active_identity) |old| {
            self.allocator.free(old);
        }

        const identity_line = lines.next() orelse "";
        const identity = mem.trim(u8, identity_line, &std.ascii.whitespace);

        if (identity.len > 0) {
            self.active_identity = try self.allocator.dupe(u8, identity);
            std.debug.print("Updated active identity to: {s}\n", .{identity});
        } else {
            self.active_identity = null;
        }

        return try protocol.buildSuccessResponse(&self.workspace.data);
    }

    fn handleRequestIdentities(self: *Agent) ![]u8 {
        // If no active identity is set, return empty list
        const identity_name = self.active_identity orelse {
            std.debug.print("No active identity set, returning empty list\n", .{});
            return try protocol.buildIdentitiesResponse(&self.workspace.data, null, null);
        };

        // Find the key file for the active identity
        const based_dir = try getBasedDir(self.allocator);
        defer self.allocator.free(based_dir);

        const key_filename = try std.fmt.allocPrint(self.allocator, "{s}/{s}.dat", .{ based_dir, identity_name });
        defer self.allocator.free(key_filename);

        // Check if key file exists
        const key_file = fs.cwd().openFile(key_filename, .{}) catch |err| {
            std.debug.print("Key file not found for identity '{s}': {}\n", .{ identity_name, err });
            return try protocol.buildIdentitiesResponse(&self.workspace.data, null, null);
        };
        key_file.close();

        // Load the key to get its public key
        const store = try self.loadKey(identity_name);
        var pubkey: [32]u8 = undefined;
        try ssh.getRawPublicKey(store, &pubkey);

        // Build the public key blob
        const blob = try protocol.buildPublicKeyBlob(&self.workspace.data, &pubkey);

        // Create a temporary buffer for the response since buildIdentitiesResponse needs the blob
        var response_buf: [4096]u8 = undefined;
        @memcpy(response_buf[0..blob.len], blob);
        const blob_copy = response_buf[0..blob.len];

        return try protocol.buildIdentitiesResponse(&self.workspace.data, blob_copy, identity_name);
    }

    fn handleSignRequest(self: *Agent, data: []const u8) ![]u8 {
        const req = protocol.parseSignRequest(data) catch {
            return try protocol.buildFailureResponse(&self.workspace.data);
        };

        const pubkey = protocol.extractPubkeyFromBlob(req.key_blob) catch {
            std.debug.print("Failed to extract pubkey from blob\n", .{});
            return try protocol.buildFailureResponse(&self.workspace.data);
        };

        const key_name = try self.findKeyByPubkey(&pubkey) orelse {
            std.debug.print("Public key not found in ~/.based/allowed\n", .{});
            return try protocol.buildFailureResponse(&self.workspace.data);
        };
        defer self.allocator.free(key_name);

        const store = self.loadKey(key_name) catch {
            std.debug.print("Failed to load key '{s}'\n", .{key_name});
            return try protocol.buildFailureResponse(&self.workspace.data);
        };

        const signature = try ssh.signForAgent(store, req.data, self.allocator);
        defer self.allocator.free(signature);

        return try protocol.buildSignResponse(&self.workspace.data, signature);
    }

    fn findKeyByPubkey(self: *Agent, pubkey: *const [32]u8) !?[]const u8 {
        const based_dir = try getBasedDir(self.allocator);
        defer self.allocator.free(based_dir);

        const allowed_path = try fs.path.join(self.allocator, &[_][]const u8{ based_dir, "allowed" });
        defer self.allocator.free(allowed_path);

        const file = fs.cwd().openFile(allowed_path, .{}) catch |err| {
            std.debug.print("Warning: Could not open ~/.based/allowed: {}\n", .{err});
            return null;
        };
        defer file.close();

        var buf: [8192]u8 = undefined;
        const bytes_read = try file.readAll(&buf);
        const content = buf[0..bytes_read];

        var name_buf: [256]u8 = undefined;
        if (protocol.findKeyInAllowed(content, pubkey, &name_buf)) |name| {
            return try self.allocator.dupe(u8, name);
        }

        return null;
    }

    fn loadKey(self: *Agent, key_name: []const u8) !*KeyStore {
        if (self.cache.get(key_name)) |store| {
            return store;
        }

        const based_dir = try getBasedDir(self.allocator);
        defer self.allocator.free(based_dir);

        const key_filename = try std.fmt.allocPrint(self.allocator, "{s}/{s}.dat", .{ based_dir, key_name });
        defer self.allocator.free(key_filename);

        const pin = try self.promptForPin(key_name);
        defer {
            @memset(@constCast(pin), 0);
            self.allocator.free(pin);
        }

        const store = try KeyStore.loadWithPin(self.allocator, key_filename, pin);
        errdefer store.destroy();

        try store.unlock();
        try self.cache.put(key_name, store);

        return store;
    }

    fn promptForPin(self: *Agent, key_name: []const u8) ![]u8 {
        const prompt = try std.fmt.allocPrint(self.allocator, "Enter PIN for {s}: ", .{key_name});
        defer self.allocator.free(prompt);

        // Try TTY
        if (self.pin_tty) |tty| {
            if (self.promptOnTTY(tty, prompt)) |pin| {
                return pin;
            } else |_| {}
        }

        // Try SSH_ASKPASS
        if (std.posix.getenv("SSH_ASKPASS")) |askpass_path| {
            if (self.promptWithProgram(askpass_path, prompt)) |pin| {
                return pin;
            } else |_| {}
        }

        // Try pinentry
        return self.promptWithPinentry(prompt) catch error.NoPINMethod;
    }

    fn promptOnTTY(self: *Agent, tty_path: []const u8, prompt: []const u8) ![]u8 {
        const tty = try fs.openFileAbsolute(tty_path, .{ .mode = .read_write });
        defer tty.close();

        const writer = tty.writer();
        const reader = tty.reader();

        if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
            const ECHO = 0o000010;
            var termios: std.os.linux.termios = undefined;
            const fd = tty.handle;

            const TCGETS: u32 = if (builtin.os.tag == .linux) 0x5401 else 0x40000000 | ((8 & 0x1fff) << 16) | ('t' << 8) | 19;
            if (std.os.linux.syscall3(.ioctl, @intCast(fd), TCGETS, @intFromPtr(&termios)) != 0) {
                return error.TermiosFailed;
            }

            const orig_lflag = termios.lflag;
            const lflag_int = @as(u32, @bitCast(termios.lflag));
            const new_lflag_int = lflag_int & ~@as(u32, ECHO);
            termios.lflag = @bitCast(new_lflag_int);

            const TCSETS: u32 = if (builtin.os.tag == .linux) 0x5402 else 0x80000000 | ((8 & 0x1fff) << 16) | ('t' << 8) | 20;
            _ = std.os.linux.syscall3(.ioctl, @intCast(fd), TCSETS, @intFromPtr(&termios));

            defer {
                termios.lflag = orig_lflag;
                _ = std.os.linux.syscall3(.ioctl, @intCast(fd), TCSETS, @intFromPtr(&termios));
            }

            try writer.writeAll(prompt);
            var buf: [256]u8 = undefined;
            const bytes_read = try reader.read(&buf);
            try writer.writeAll("\n");

            const pin = mem.trim(u8, buf[0..bytes_read], &std.ascii.whitespace);
            return try self.allocator.dupe(u8, pin);
        } else {
            try writer.writeAll(prompt);
            var buf: [256]u8 = undefined;
            const bytes_read = try reader.read(&buf);
            const pin = mem.trim(u8, buf[0..bytes_read], &std.ascii.whitespace);
            return try self.allocator.dupe(u8, pin);
        }
    }

    fn promptWithProgram(self: *Agent, program_path: []const u8, prompt: []const u8) ![]u8 {
        var child = std.process.Child.init(&[_][]const u8{ program_path, prompt }, self.allocator);
        child.stdout_behavior = .Pipe;
        child.stderr_behavior = .Ignore;

        try child.spawn();

        const stdout = child.stdout.?.reader();
        var buf: [256]u8 = undefined;
        const bytes_read = try stdout.read(&buf);

        const result = try child.wait();
        if (result != .Exited or result.Exited != 0) {
            return error.ProgramFailed;
        }

        const pin = mem.trim(u8, buf[0..bytes_read], &std.ascii.whitespace);
        return try self.allocator.dupe(u8, pin);
    }

    fn promptWithPinentry(self: *Agent, prompt: []const u8) ![]u8 {
        const pinentry_paths = [_][]const u8{
            "/usr/bin/pinentry",
            "/usr/local/bin/pinentry",
            "/opt/homebrew/bin/pinentry",
        };

        for (pinentry_paths) |path| {
            const result = self.promptWithProgram(path, prompt) catch continue;
            return result;
        }

        return error.PinentryNotFound;
    }
};

fn getBasedDir(allocator: mem.Allocator) ![]const u8 {
    const home = std.posix.getenv("HOME") orelse return error.NoHomeDir;
    return try fs.path.join(allocator, &[_][]const u8{ home, ".based" });
}

fn getCurrentTTY(allocator: mem.Allocator) ![]u8 {
    if (builtin.os.tag == .linux) {
        // On Linux, read /proc/self/fd/0 symlink
        var buf: [256]u8 = undefined;
        const path = "/proc/self/fd/0";
        const tty_path = try std.posix.readlink(path, &buf);

        // Only return if it's actually a tty device
        if (mem.startsWith(u8, tty_path, "/dev/")) {
            return try allocator.dupe(u8, tty_path);
        }
        return error.NoTTY;
    } else if (builtin.os.tag == .macos) {
        // On macOS, we can try /dev/tty directly or use F_GETPATH
        const fd = std.posix.STDIN_FILENO;
        var buf: [1024]u8 = undefined;
        const F_GETPATH = 50;
        const result = std.os.darwin.fcntl(fd, F_GETPATH, @intFromPtr(&buf));
        if (result == 0) {
            const path = mem.sliceTo(&buf, 0);
            if (mem.startsWith(u8, path, "/dev/")) {
                return try allocator.dupe(u8, path);
            }
        }
        return error.NoTTY;
    }
    return error.NoTTY;
}

fn getSocketPath(allocator: mem.Allocator) ![]const u8 {
    const user = std.posix.getenv("USER") orelse "unknown";
    return try std.fmt.allocPrint(allocator, "/tmp/based-agent.{s}.sock", .{user});
}

fn checkExistingAgent(socket_path: []const u8) bool {
    const addr = net.Address.initUnix(socket_path) catch return false;
    const stream = net.tcpConnectToAddress(addr) catch return false;
    stream.close();
    return true;
}

fn outputShellConfig(socket_path: []const u8, pid: std.posix.pid_t) !void {
    const stdout = std.io.getStdOut().writer();
    const shell = std.posix.getenv("SHELL") orelse "";

    _ = pid;
    if (mem.endsWith(u8, shell, "fish")) {
        try stdout.print("setenv SSH_AUTH_SOCK {s};\n", .{socket_path});
        //try stdout.print("echo Agent pid {d};\n", .{pid});
    } else {
        try stdout.print("SSH_AUTH_SOCK={s}; export SSH_AUTH_SOCK;\n", .{socket_path});
        //try stdout.print("echo Agent pid {d};\n", .{pid});
    }
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);
    const socket_path = try getSocketPath(allocator);
    defer allocator.free(socket_path);

    // Handle tty-update command
    if (args.len >= 2 and mem.eql(u8, args[1], "tty-update")) {
        try sendTtyUpdate(allocator, socket_path, args[2], args[3]);
        return;
    }

    // Check if agent already running
    if (checkExistingAgent(socket_path)) {
        // Agent running, just output config and exit
        try outputShellConfig(socket_path, 0);
        return;
    }

    // No agent running, start one
    // Clean up stale socket file
    fs.cwd().deleteFile(socket_path) catch {};

    // Create socket BEFORE forking
    const addr = try net.Address.initUnix(socket_path);
    var server = try addr.listen(.{});

    // Fork
    const pid = try std.posix.fork();

    if (pid > 0) {
        // Parent: close the server socket, output config, exit
        server.deinit();
        try outputShellConfig(socket_path, pid);
        return;
    }

    // Child: detach from terminal
    if (builtin.os.tag == .linux) {
        _ = std.os.linux.setsid();
    } else if (builtin.os.tag == .macos) {
        _ = try setSid();
    }

    const devnull = try fs.openFileAbsolute("/dev/null", .{ .mode = .read_write });
    try std.posix.dup2(devnull.handle, std.posix.STDOUT_FILENO);
    try std.posix.dup2(devnull.handle, std.posix.STDERR_FILENO);
    try std.posix.dup2(devnull.handle, std.posix.STDIN_FILENO);
    devnull.close();

    // Create agent with existing server
    var agent = Agent{
        .allocator = allocator,
        .socket_path = socket_path,
        .server = server,
        .cache = Agent.KeyCache.init(allocator),
        .workspace = protocol.ProtocolWorkspace.init(),
        .running = true,
        .pin_tty = null,
        .active_identity = null,
    };
    defer agent.deinit();

    try agent.run();
}

fn sendTtyUpdate(allocator: mem.Allocator, socket_path: []const u8, tty_path: []const u8, identity: []const u8) !void {
    const addr = try net.Address.initUnix(socket_path);
    //    const stream = try net.tcpConnectToAddress(addr);
    //  defer stream.close();

    const stream = net.Stream{ .handle = try std.posix.socket(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0) };
    defer stream.close();
    try std.posix.connect(stream.handle, &addr.any, addr.getOsSockLen());

    const msg_len: u32 = @intCast(1 + tty_path.len + 1 + identity.len);
    var buf: [512]u8 = undefined;

    mem.writeInt(u32, buf[0..4], msg_len, .big);
    buf[4] = protocol.BASED_AGENTC_TTY_UPDATE;
    @memcpy(buf[5 .. 5 + tty_path.len], tty_path);
    buf[5 + tty_path.len] = '\n';
    @memcpy(buf[6 + tty_path.len .. 6 + tty_path.len + identity.len], identity);

    try stream.writeAll(buf[0 .. 4 + msg_len]);

    _ = try stream.read(buf[0..5]);
    _ = allocator;
}
