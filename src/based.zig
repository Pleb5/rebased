const std = @import("std");
const builtin = @import("builtin");
const mem = std.mem;

const error_handling = @import("error_handling.zig");
const KeyStore = @import("keystore.zig").KeyStore;
const bip340 = @import("bip340.zig");
const helpers = @import("helpers.zig");
const ssh = @import("ssh.zig");
const minisign = @import("based_minisign.zig");

var gpa = std.heap.GeneralPurposeAllocator(.{}){};
var handles = std.ArrayList(*KeyStore).init(gpa.allocator());

fn deinitAll() void {
    for (handles.items) |store| {
        store.save() catch {};
        store.destroy();
    }
    handles.clearAndFree();
    _ = gpa.deinit();
}

const cleanup_registered = blk: {
    if (builtin.os.tag == .linux) {
        const atexit = struct {
            extern "c" fn atexit(func: *const fn () callconv(.C) void) c_int;

            fn cleanup() callconv(.C) void {
                deinitAll();
            }
        };
        _ = atexit.atexit(atexit.cleanup);
    }
    break :blk true;
};

// C ABI exports
export fn based_open(filename: [*:0]const u8) callconv(.C) usize {
    const fname = mem.span(filename);
    const store = KeyStore.load(gpa.allocator(), fname) catch |err| {
        error_handling.setError("Failed to open: {s}", .{@errorName(err)});
        return 0;
    };

    handles.append(store) catch {
        error_handling.setError("Failed to register handle", .{});
        store.destroy();
        return 0;
    };

    return @intFromPtr(store);
}

export fn based_open_with_pin(filename: [*:0]const u8, pin: [*:0]const u8) callconv(.C) usize {
    const fname = mem.span(filename);
    const pin_str = mem.span(pin);

    const store = KeyStore.loadWithPin(gpa.allocator(), fname, pin_str) catch |err| {
        error_handling.setError("Failed to open with pin: {s}", .{@errorName(err)});
        return 0;
    };

    handles.append(store) catch {
        error_handling.setError("Failed to register handle", .{});
        store.destroy();
        return 0;
    };

    return @intFromPtr(store);
}

export fn based_generate(handle: usize) callconv(.C) usize {
    const store: *KeyStore = @ptrFromInt(handle);
    store.generateKey() catch |err| {
        error_handling.setError("Failed to generate: {s}", .{@errorName(err)});
        return 0;
    };
    return handle;
}

export fn based_set_nsec(handle: usize) callconv(.C) usize {
    const store: *KeyStore = @ptrFromInt(handle);
    helpers.setNsec(store) catch |err| {
        error_handling.setError("Failed to set nsec: {s}", .{@errorName(err)});
        return 0;
    };
    return handle;
}

export fn based_nsec(handle: usize) callconv(.C) usize {
    const store: *KeyStore = @ptrFromInt(handle);
    helpers.getNsec(store) catch |err| {
        error_handling.setError("Failed to output nsec: {s}", .{@errorName(err)});
        return 0;
    };
    return 1;
}

export fn based_npub(handle: usize, out: [*]u8, out_len: usize) callconv(.C) usize {
    if (out_len < 64) {
        error_handling.setError("Output buffer too small for npub (need at least 64 bytes)", .{});
        return 0;
    }

    const store: *KeyStore = @ptrFromInt(handle);
    const buf = out[0..out_len];
    const npub = helpers.getNpub(store, buf) catch return 0;

    if (npub.len + 1 > out_len) {
        error_handling.setError("Output buffer too small for npub", .{});
        return 0;
    }

    out[npub.len] = 0;
    return npub.len;
}

export fn based_sign(handle: usize, msg: [*]const u8, msg_len: usize, sig_out: [*]u8, sig_out_len: usize) callconv(.C) usize {
    if (sig_out_len < 64) {
        error_handling.setError("Signature buffer too small (need 64 bytes)", .{});
        return 0;
    }

    const store: *KeyStore = @ptrFromInt(handle);
    const message = msg[0..msg_len];

    const sig = bip340.sign(store, message, gpa.allocator()) catch return 0;
    defer gpa.allocator().free(sig);

    @memcpy(sig_out[0..64], sig);
    return 64;
}

export fn based_verify_bip340(pubkey: [*]const u8, msg_hash: [*]const u8, signature: [*]const u8) callconv(.C) bool {
    const pk: *const [32]u8 = @ptrCast(pubkey);
    const hash: *const [32]u8 = @ptrCast(msg_hash);
    const sig: *const [64]u8 = @ptrCast(signature);

    return bip340.verify(pk, hash, sig);
}

export fn based_ssh_sign(handle: usize, payload: [*]const u8, payload_len: usize, namespace: [*:0]const u8, out: [*]u8, out_len: usize) callconv(.C) usize {
    if (out_len < 256) {
        error_handling.setError("Output buffer too small for SSH signature (need at least 256 bytes)", .{});
        return 0;
    }

    const store: *KeyStore = @ptrFromInt(handle);
    const data = payload[0..payload_len];
    const ns = mem.span(namespace);

    const packet = ssh.sign(store, data, ns, gpa.allocator()) catch return 0;
    defer gpa.allocator().free(packet);

    if (packet.len + 1 > out_len) {
        error_handling.setError("Output buffer too small for SSH signature", .{});
        return 0;
    }

    @memcpy(out[0..packet.len], packet);
    out[packet.len] = 0;
    return packet.len;
}

export fn based_ssh_pubkey(handle: usize, out: [*]u8, out_len: usize) callconv(.C) usize {
    if (out_len < 128) {
        error_handling.setError("Output buffer too small for SSH public key (need at least 128 bytes)", .{});
        return 0;
    }

    const store: *KeyStore = @ptrFromInt(handle);
    const buf = out[0..out_len];
    const pubkey = ssh.getPublicKey(store, buf) catch return 0;

    if (pubkey.len + 1 > out_len) {
        error_handling.setError("Output buffer too small for SSH public key", .{});
        return 0;
    }

    out[pubkey.len] = 0;
    return pubkey.len;
}

export fn based_set_email(handle: usize, email: [*:0]const u8) callconv(.C) usize {
    const store: *KeyStore = @ptrFromInt(handle);
    const email_str = mem.span(email);
    store.setEmail(email_str) catch |err| {
        error_handling.setError("Failed to set email: {s}", .{@errorName(err)});
        return 0;
    };
    return handle;
}

export fn based_get_email(handle: usize, out: [*]u8, out_len: usize) callconv(.C) usize {
    if (out_len < 257) {
        error_handling.setError("Output buffer too small for email (need at least 257 bytes)", .{});
        return 0;
    }

    const store: *KeyStore = @ptrFromInt(handle);
    const buf = out[0..out_len];
    const email = store.getEmail(buf) catch return 0;

    if (email.len + 1 > out_len) {
        error_handling.setError("Output buffer too small for email", .{});
        return 0;
    }

    out[email.len] = 0;
    return email.len;
}

export fn based_write(handle: usize) callconv(.C) usize {
    const store: *KeyStore = @ptrFromInt(handle);
    store.save() catch |err| {
        error_handling.setError("Failed to write: {s}", .{@errorName(err)});
        return 0;
    };
    return handle;
}

export fn based_close(handle: usize) callconv(.C) usize {
    const store: *KeyStore = @ptrFromInt(handle);
    store.save() catch {};
    store.destroy();

    for (handles.items, 0..) |h, i| {
        if (h == store) {
            _ = handles.swapRemove(i);
            break;
        }
    }

    return 1;
}

export fn is_error() callconv(.C) bool {
    return error_handling.hasError();
}

export fn based_last_error() callconv(.C) [*:0]const u8 {
    if (error_handling.getLastError()) |err| {
        return @ptrCast(err.ptr);
    }
    return "No error";
}

export fn based_clear_error() callconv(.C) void {
    error_handling.clearError();
}

export fn based_minisign_sign(
    handle: usize,
    hash: [*]const u8,
    hash_len: usize,
    sha256_hash: [*]const u8,
    sha256_hash_len: usize,
    filename: [*:0]const u8,
    tag: [*:0]const u8,
    sig_out: [*]u8,
    sig_out_len: usize,
) callconv(.C) usize {
    if (hash_len != 64) {
        error_handling.setError("Hash must be exactly 64 bytes (Blake2b-512)", .{});
        return 0;
    }
    if (sha256_hash_len != 32) {
        error_handling.setError("SHA256 hash must be exactly 32 bytes", .{});
        return 0;
    }

    const store: *KeyStore = @ptrFromInt(handle);
    const hash_bytes: *const [64]u8 = @ptrCast(hash);
    const sha256_bytes: *const [32]u8 = @ptrCast(sha256_hash);
    const filename_str = mem.span(filename);
    const tag_str = mem.span(tag);

    const signature = minisign.sign(store, hash_bytes, sha256_bytes, filename_str, tag_str, gpa.allocator()) catch |err| {
        error_handling.setError("Failed to sign: {s}", .{@errorName(err)});
        return 0;
    };
    defer gpa.allocator().free(signature);

    if (signature.len + 1 > sig_out_len) {
        error_handling.setError("Output buffer too small for signature (need {d} bytes)", .{signature.len + 1});
        return 0;
    }

    @memcpy(sig_out[0..signature.len], signature);
    sig_out[signature.len] = 0;

    return signature.len;
}

export fn based_minisign_verify(
    pubkey: [*]const u8,
    hash: [*]const u8,
    hash_len: usize,
    sha256_hash: [*]const u8,
    sha256_hash_len: usize,
    signature: [*:0]const u8,
    trusted_comment_buf: [*]u8,
    trusted_comment_buf_len: usize,
) callconv(.C) c_int {
    if (hash_len != 64) {
        error_handling.setError("Hash must be exactly 64 bytes (Blake2b-512)", .{});
        return -1;
    }
    if (sha256_hash_len != 32) {
        error_handling.setError("SHA256 hash must be exactly 32 bytes", .{});
        return -1;
    }

    const pk: *const [32]u8 = @ptrCast(@alignCast(pubkey));
    const hash_bytes: *const [64]u8 = @ptrCast(@alignCast(hash));
    const sha256_bytes: *const [32]u8 = @ptrCast(@alignCast(sha256_hash));
    const sig_str = mem.span(signature);

    // Sanity check signature length
    if (sig_str.len < 100 or sig_str.len > 10000) {
        error_handling.setError("Signature length unreasonable: {d}", .{sig_str.len});
        return -1;
    }

    const trusted_comment = minisign.verify(pk, hash_bytes, sha256_bytes, sig_str, gpa.allocator()) catch |err| {
        error_handling.setError("Verification failed: {s}", .{@errorName(err)});
        return -1;
    };
    defer gpa.allocator().free(trusted_comment);

    // Copy trusted comment to buffer if it fits
    const copy_len = @min(trusted_comment.len, trusted_comment_buf_len - 1);
    @memcpy(trusted_comment_buf[0..copy_len], trusted_comment[0..copy_len]);
    trusted_comment_buf[copy_len] = 0; // Null terminate

    // Return length of trusted comment (or negative if truncated)
    if (trusted_comment.len >= trusted_comment_buf_len) {
        return -2; // Truncated
    }

    return @intCast(trusted_comment.len);
}

export fn based_minisign_pubkey(handle: usize, out: [*]u8, out_len: usize) callconv(.C) usize {
    if (out_len < 128) {
        error_handling.setError("Output buffer too small for public key (need at least 128 bytes)", .{});
        return 0;
    }

    const store: *KeyStore = @ptrFromInt(handle);

    const pubkey = minisign.getPublicKey(store, gpa.allocator()) catch |err| {
        error_handling.setError("Failed to get public key: {s}", .{@errorName(err)});
        return 0;
    };
    defer gpa.allocator().free(pubkey);

    if (pubkey.len + 1 > out_len) {
        error_handling.setError("Output buffer too small for public key (need {d} bytes)", .{pubkey.len + 1});
        return 0;
    }

    @memcpy(out[0..pubkey.len], pubkey);
    out[pubkey.len] = 0;
    return pubkey.len;
}
