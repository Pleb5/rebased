// WebSocket Client - RFC 6455 implementation for Nostr relay communication
//
// SCOPE: Client-side WebSocket with text frame support for JSON messages
// FEATURES:
// - Secure (wss://) and insecure (ws://) connections
// - Automatic masking (required for clients)
// - Ping/pong handling
// - Clean close handshake
//
// LIMITATIONS:
// - Text frames only (sufficient for Nostr)
// - No fragmentation support
// - No compression
//
// USAGE:
//   var ws = try WebSocket.connect(allocator, "wss://relay.damus.io");
//   defer ws.close();
//   try ws.send("["EVENT", {...}]");
//   const msg = try ws.receive(buffer);

const std = @import("std");
const net = std.net;
const crypto = std.crypto;
const mem = std.mem;

pub const WebSocket = struct {
    allocator: mem.Allocator,
    stream: net.Stream,
    tls_client: ?*TlsContext,
    closed: bool,

    const magic_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const max_frame_size = 1024 * 1024; // 1MB max frame

    pub const Error = error{
        InvalidUrl,
        HandshakeFailed,
        ConnectionClosed,
        FrameTooLarge,
        InvalidFrame,
        UnsupportedOpcode,
        TlsInitializationFailed,
        TlsFailure,
    } || mem.Allocator.Error || net.TcpConnectToHostError;

    pub const Opcode = enum(u4) {
        continuation = 0x0,
        text = 0x1,
        binary = 0x2,
        close = 0x8,
        ping = 0x9,
        pong = 0xA,
        _,
    };

    const TlsContext = struct {
        client: crypto.tls.Client,
        read_buf: []u8,
        write_buf: []u8,
        allocator: mem.Allocator,

        // Key changes needed in your TlsContext.init method:
        fn init(allocator: mem.Allocator, stream: net.Stream, host: []const u8) !*TlsContext {
            const ctx = try allocator.create(TlsContext);
            errdefer allocator.destroy(ctx);

            // Allocate TLS protocol buffers
            const tls_read_buf = try allocator.alloc(u8, 4096);
            errdefer allocator.free(tls_read_buf);

            const tls_write_buf = try allocator.alloc(u8, 4096);
            errdefer allocator.free(tls_write_buf);

            // Create certificate bundle
            var bundle = crypto.Certificate.Bundle{};
            bundle.rescan(allocator) catch |err| {
                allocator.free(tls_write_buf);
                allocator.free(tls_read_buf);
                allocator.destroy(ctx);
                std.log.err("Failed to rescan certificates: {}", .{err});
                return error.TlsInitializationFailed;
            };
            defer bundle.deinit(allocator);

            const client = crypto.tls.Client.init(stream, .{
                .host = .{ .explicit = host },
                .ca = .{ .bundle = bundle },
            }) catch |err| {
                bundle.deinit(allocator);
                allocator.free(tls_write_buf);
                allocator.free(tls_read_buf);
                allocator.destroy(ctx);
                std.log.err("TLS init failed: {}", .{err});
                return error.TlsInitializationFailed;
            };

            // Initialize TLS client - pass stream directly, not reader/writer
            ctx.* = .{
                .client = client,
                .read_buf = tls_read_buf,
                .write_buf = tls_write_buf,
                .allocator = allocator,
            };
            return ctx;
        }

        fn deinit(self: *TlsContext) void {
            self.allocator.free(self.write_buf);
            self.allocator.free(self.read_buf);
            self.allocator.destroy(self);
        }
    };

    pub fn connect(allocator: mem.Allocator, url: []const u8) Error!WebSocket {
        const parsed = try parseUrl(url);

        // Connect TCP
        const stream = try net.tcpConnectToHost(allocator, parsed.host, parsed.port);
        errdefer stream.close();

        var ws = WebSocket{
            .allocator = allocator,
            .stream = stream,
            .tls_client = null,
            .closed = false,
        };

        // Upgrade to TLS if needed
        if (parsed.use_tls) {
            ws.tls_client = try TlsContext.init(allocator, stream, parsed.host);
        }
        errdefer if (ws.tls_client) |tls| tls.deinit();

        // Perform WebSocket handshake
        try ws.handshake(parsed.host, parsed.path);

        return ws;
    }

    pub fn close(self: *WebSocket) void {
        if (self.closed) return;
        self.closed = true;

        // Send close frame (best effort)
        const close_frame = [_]u8{ 0x88, 0x00 };
        _ = self.writeRaw(&close_frame) catch {};

        if (self.tls_client) |tls_ctx| {
            _ = tls_ctx.client.writeEnd(self.stream, "", true) catch {};
            tls_ctx.deinit();
        }
        self.stream.close();
    }

    pub fn send(self: *WebSocket, message: []const u8) Error!void {
        return self.sendFrame(message, .text);
    }

    fn sendFrame(self: *WebSocket, message: []const u8, opcode: Opcode) Error!void {
        if (self.closed) return error.ConnectionClosed;
        if (message.len > max_frame_size) return error.FrameTooLarge;

        var frame = std.ArrayList(u8).init(self.allocator);
        defer frame.deinit();

        // FIN + opcode - use u8 here, not u4
        try frame.append(@as(u8, 0x80) | @intFromEnum(opcode));

        // Payload length + mask bit
        if (message.len < 126) {
            try frame.append(@intCast(0x80 | message.len));
        } else if (message.len <= 0xFFFF) {
            try frame.append(0x80 | 126);
            try frame.append(@intCast(message.len >> 8));
            try frame.append(@intCast(message.len & 0xFF));
        } else {
            try frame.append(0x80 | 127);
            var len = message.len;
            for (0..8) |_| {
                try frame.append(@intCast((len >> 56) & 0xFF));
                len <<= 8;
            }
        }

        // Generate masking key
        var mask: [4]u8 = undefined;
        crypto.random.bytes(&mask);
        try frame.appendSlice(&mask);

        // Masked payload
        for (message, 0..) |byte, i| {
            try frame.append(byte ^ mask[i % 4]);
        }

        try self.writeRaw(frame.items);
    }

    pub fn receive(self: *WebSocket, buffer: []u8) Error![]const u8 {
        if (self.closed) return error.ConnectionClosed;

        while (true) {
            // Read frame header (2 bytes minimum)
            var header: [2]u8 = undefined;
            try self.readExact(&header);

            const fin = (header[0] & 0x80) != 0;
            const opcode: Opcode = @enumFromInt(header[0] & 0x0F);
            const masked = (header[1] & 0x80) != 0;
            var payload_len: usize = @intCast(header[1] & 0x7F);

            // Extended payload length
            if (payload_len == 126) {
                var len_bytes: [2]u8 = undefined;
                try self.readExact(&len_bytes);
                payload_len = (@as(usize, len_bytes[0]) << 8) | len_bytes[1];
            } else if (payload_len == 127) {
                var len_bytes: [8]u8 = undefined;
                try self.readExact(&len_bytes);
                payload_len = 0;
                for (len_bytes) |byte| {
                    payload_len = (payload_len << 8) | byte;
                }
            }

            if (payload_len > max_frame_size) return error.FrameTooLarge;

            // Masking key (servers shouldn't mask, but handle it)
            var mask: [4]u8 = undefined;
            if (masked) {
                try self.readExact(&mask);
            }

            // Read payload
            if (payload_len > buffer.len) return error.FrameTooLarge;
            const payload = buffer[0..payload_len];
            if (payload_len > 0) {
                try self.readExact(payload);
                if (masked) {
                    for (payload, 0..) |*byte, i| {
                        byte.* ^= mask[i % 4];
                    }
                }
            }

            switch (opcode) {
                .text => {
                    if (!fin) return error.UnsupportedOpcode; // No fragmentation
                    return payload;
                },
                .close => {
                    self.closed = true;
                    return error.ConnectionClosed;
                },
                .ping => {
                    // Respond with pong
                    try self.sendPong(payload);
                },
                .pong => {
                    // Ignore
                },
                else => return error.UnsupportedOpcode,
            }
        }
    }

    fn sendPong(self: *WebSocket, payload: []const u8) Error!void {
        return self.sendFrame(payload, .pong);
    }

    fn handshake(self: *WebSocket, host: []const u8, path: []const u8) Error!void {
        var key: [16]u8 = undefined;
        crypto.random.bytes(&key);

        var key_b64: [24]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&key_b64, &key);

        // Build HTTP upgrade request
        var request = std.ArrayList(u8).init(self.allocator);
        defer request.deinit();

        try request.writer().print("GET {s} HTTP/1.1\r\n" ++
            "Host: {s}\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: {s}\r\n" ++
            "Sec-WebSocket-Version: 13\r\n" ++
            "\r\n", .{ path, host, key_b64 });

        try self.writeRaw(request.items);

        // Read response
        var response_buf: [4096]u8 = undefined;
        const response_len = try self.readRaw(&response_buf);
        const response = response_buf[0..response_len];

        // Validate response
        if (!mem.startsWith(u8, response, "HTTP/1.1 101")) {
            return error.HandshakeFailed;
        }

        // Compute expected accept key
        var hasher = crypto.hash.Sha1.init(.{});
        hasher.update(&key_b64);
        hasher.update(magic_guid);
        var hash: [20]u8 = undefined;
        hasher.final(&hash);

        var expected_accept: [28]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&expected_accept, &hash);

        // Verify Sec-WebSocket-Accept header
        var found_accept = false;
        var lines = mem.splitAny(u8, response, "\r\n");
        while (lines.next()) |line| {
            if (mem.startsWith(u8, line, "Sec-WebSocket-Accept:")) {
                const value = mem.trim(u8, line[21..], " \t");
                if (mem.eql(u8, value, &expected_accept)) {
                    found_accept = true;
                    break;
                }
            }
        }

        if (!found_accept) return error.HandshakeFailed;
    }

    fn writeRaw(self: *WebSocket, data: []const u8) Error!void {
        if (self.tls_client) |tls_ctx| {
            _ = tls_ctx.client.write(self.stream, data) catch |err| {
                std.log.err("TLS write failed: {}", .{err});
                return error.TlsFailure;
            };
        } else {
            self.stream.writeAll(data) catch |err| switch (err) {
                error.BrokenPipe,
                error.ConnectionResetByPeer,
                => return error.ConnectionClosed,
                error.WouldBlock => return error.ConnectionClosed,
                else => {
                    std.log.err("Stream write failed: {}", .{err});
                    return error.TlsFailure; // Reuse TlsFailure for general I/O errors
                },
            };
        }
    }

    fn readRaw(self: *WebSocket, buffer: []u8) Error!usize {
        if (self.tls_client) |tls_ctx| {
            return tls_ctx.client.read(self.stream, buffer) catch |err| {
                std.log.err("TLS read failed: {}", .{err});
                return error.TlsFailure;
            };
        } else {
            return self.stream.read(buffer) catch |err| switch (err) {
                error.BrokenPipe,
                error.ConnectionResetByPeer,
                => return error.ConnectionClosed,
                error.WouldBlock => return error.ConnectionClosed,
                else => {
                    std.log.err("Stream read failed: {}", .{err});
                    return error.TlsFailure;
                },
            };
        }
    }

    fn readExact(self: *WebSocket, buffer: []u8) Error!void {
        var pos: usize = 0;
        while (pos < buffer.len) {
            const n = try self.readRaw(buffer[pos..]);
            if (n == 0) return error.ConnectionClosed;
            pos += n;
        }
    }

    const ParsedUrl = struct {
        use_tls: bool,
        host: []const u8,
        port: u16,
        path: []const u8,
    };

    fn parseUrl(url: []const u8) Error!ParsedUrl {
        var use_tls = false;
        var rest = url;

        if (mem.startsWith(u8, url, "wss://")) {
            use_tls = true;
            rest = url[6..];
        } else if (mem.startsWith(u8, url, "ws://")) {
            rest = url[5..];
        } else {
            return error.InvalidUrl;
        }

        // Find path separator
        const path_start = mem.indexOfScalar(u8, rest, '/') orelse rest.len;
        const host_port = rest[0..path_start];
        const path = if (path_start < rest.len) rest[path_start..] else "/";

        // Parse host:port
        if (mem.indexOfScalar(u8, host_port, ':')) |colon| {
            const host = host_port[0..colon];
            const port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch {
                return error.InvalidUrl;
            };
            return .{
                .use_tls = use_tls,
                .host = host,
                .port = port,
                .path = path,
            };
        }

        // Default ports
        return .{
            .use_tls = use_tls,
            .host = host_port,
            .port = if (use_tls) 443 else 80,
            .path = path,
        };
    }
};
