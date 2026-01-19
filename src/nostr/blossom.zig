// Blossom - File uploads to Blossom servers with Nostr auth
//
// SCOPE: Upload files to Blossom servers with NIP-98 authentication
// - SHA256 hash calculation
// - Blossom auth events (kind 27235)
// - Multiple endpoint support with fallback
// - Upload verification
//
// AUTHENTICATION:
// Uses NIP-98 HTTP auth: Base64-encoded Nostr event in Authorization header
// Event tags: ["u", url], ["method", "PUT"], ["payload", sha256_hex]
//
// USAGE:
//   const url = try uploadToBlossom(allocator, client, key_name, file_data, endpoints);

const std = @import("std");
const mem = std.mem;
const crypto = std.crypto;

const Event = @import("nostr_events").Event;
const Kind = @import("nostr_events").Kind;
const agent = @import("agent_client");

pub const UploadError = error{
    AllEndpointsFailed,
    InvalidResponse,
    HashMismatch,
} || std.fmt.AllocPrintError || std.http.Client.RequestError;

/// Upload file to Blossom with multiple endpoint fallback
pub fn uploadToBlossom(
    allocator: mem.Allocator,
    client: *agent.Client,
    key_name: []const u8,
    file_data: []const u8,
    endpoints: []const []const u8,
) UploadError![]const u8 {
    // Calculate SHA256 hash
    var hash: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash(file_data, &hash, .{});

    var hash_hex: [64]u8 = undefined;
    _ = std.fmt.bufPrint(&hash_hex, "{}", .{std.fmt.fmtSliceHexLower(&hash)}) catch unreachable;

    // Try each endpoint
    for (endpoints) |endpoint| {
        uploadToEndpoint(
            allocator,
            client,
            key_name,
            file_data,
            &hash_hex,
            endpoint,
        ) catch |err| {
            std.debug.print("Failed {s}: {}\n", .{ endpoint, err });
            continue;
        };

        // Success - construct URL
        // Extract base server: protocol://host:port
        const base_server = extractBaseServer(endpoint) catch continue;
        return try std.fmt.allocPrint(
            allocator,
            "{s}/{s}",
            .{ base_server, &hash_hex },
        );
    }

    return error.AllEndpointsFailed;
}

fn uploadToEndpoint(
    allocator: mem.Allocator,
    client: *agent.Client,
    key_name: []const u8,
    file_data: []const u8,
    sha256_hex: []const u8,
    endpoint: []const u8,
) !void {
    // Create auth event (kind 27235 - Blossom auth)
    var event = Event.init(allocator, Kind.blossom_auth);
    defer event.deinit();

    try event.setContent("");
    try event.addTag(&.{ "u", endpoint });
    try event.addTag(&.{ "method", "PUT" });
    try event.addTag(&.{ "payload", sha256_hex });

    // Sign the event
    try event.sign(client, key_name);

    // Serialize auth event to JSON
    var auth_json = std.ArrayList(u8).init(allocator);
    defer auth_json.deinit();
    try event.toJson(auth_json.writer());

    // Base64 encode the JSON
    const encoder = std.base64.standard.Encoder;
    const auth_b64 = try allocator.alloc(u8, encoder.calcSize(auth_json.items.len));
    defer allocator.free(auth_b64);
    _ = encoder.encode(auth_b64, auth_json.items);

    // Create HTTP client
    var http_client = std.http.Client{ .allocator = allocator };
    defer http_client.deinit();

    // Parse URI
    const uri = try std.Uri.parse(endpoint);

    // Prepare extra headers
    const auth_header = try std.fmt.allocPrint(
        allocator,
        "Nostr {s}",
        .{auth_b64},
    );
    defer allocator.free(auth_header);

    const extra_headers = [_]std.http.Header{
        .{ .name = "Authorization", .value = auth_header },
        .{ .name = "Content-Type", .value = "application/octet-stream" },
    };

    // Prepare request
    var header_buf: [4096]u8 = undefined;
    var req = try http_client.open(.PUT, uri, .{
        .extra_headers = &extra_headers,
        .server_header_buffer = &header_buf,
    });
    defer req.deinit();

    // Send request with body
    req.transfer_encoding = .{ .content_length = file_data.len };
    try req.send();
    try req.writeAll(file_data);
    try req.finish();

    // Wait for response
    try req.wait();

    if (req.response.status != .ok and req.response.status != .created) {
        return error.InvalidResponse;
    }

    // Read response body (optional verification)
    var response_buf: [4096]u8 = undefined;
    const response_len = try req.readAll(&response_buf);
    const response = response_buf[0..response_len];

    // Try to parse JSON response
    if (response.len > 0) {
        const parsed = std.json.parseFromSlice(
            std.json.Value,
            allocator,
            response,
            .{},
        ) catch {
            // Response not JSON, assume success
            return;
        };
        defer parsed.deinit();

        // Verify hash if present
        if (parsed.value.object.get("sha256")) |sha256_value| {
            if (!mem.eql(u8, sha256_value.string, sha256_hex)) {
                return error.HashMismatch;
            }
        }
    }
}

fn extractBaseServer(endpoint: []const u8) ![]const u8 {
    // Extract protocol://host:port from full URL
    // e.g., "https://blossom.primal.net/upload" -> "https://blossom.primal.net"

    var scheme_end: usize = 0;
    if (mem.indexOf(u8, endpoint, "://")) |pos| {
        scheme_end = pos + 3;
    } else {
        return error.InvalidUrl;
    }

    // Find end of host:port (before path)
    const path_start = mem.indexOfScalarPos(u8, endpoint, scheme_end, '/') orelse endpoint.len;

    return endpoint[0..path_start];
}
