// Helper functions for nsec/npub that use KeyStore methods
const std = @import("std");
const fs = std.fs;
const mem = std.mem;
const builtin = @import("builtin");
const crypto = std.crypto;
const Secp256k1 = crypto.ecc.Secp256k1;
const Scalar = Secp256k1.scalar.Scalar;

const Bech32 = @import("bech32.zig").Bech32;
const KeyStore = @import("keystore.zig").KeyStore;
const error_handling = @import("error_handling.zig");

pub fn setNsec(store: *KeyStore) !void {
    @memset(store.pin_input, 0);
    defer @memset(store.pin_input, 0);

    const prompt = "Enter nsec (bech32 or hex): ";

    var nsec_slice: []u8 = undefined;

    if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
        const tty = try fs.openFileAbsolute("/dev/tty", .{ .mode = .read_write });
        defer tty.close();

        const stderr = std.io.getStdErr().writer();
        try stderr.writeAll(prompt);

        const bytes_read = try tty.read(store.pin_input);
        nsec_slice = store.pin_input[0..bytes_read];
    } else {
        const stdin = std.io.getStdIn();
        const stderr = std.io.getStdErr().writer();

        try stderr.writeAll(prompt);
        const bytes_read = try stdin.read(store.pin_input);
        nsec_slice = store.pin_input[0..bytes_read];
    }

    var nsec = mem.sliceTo(nsec_slice, '\n');
    while (nsec.len > 0 and (nsec[nsec.len - 1] == ' ' or nsec[nsec.len - 1] == '\t' or nsec[nsec.len - 1] == '\r')) {
        nsec = nsec[0 .. nsec.len - 1];
    }
    while (nsec.len > 0 and (nsec[0] == ' ' or nsec[0] == '\t')) {
        nsec = nsec[1..];
    }

    if (nsec.len == 0) {
        error_handling.setError("Empty nsec provided", .{});
        return error.InvalidNsec;
    }

    const was_encrypted = store.encrypted;
    if (was_encrypted) {
        try store.unlock();
    }
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    @memset(store.workspace, 0);
    defer @memset(store.workspace, 0);

    const decoded_slice = store.workspace[0..32];

    if (mem.startsWith(u8, nsec, "nsec1")) {
        const result = Bech32.decode(nsec, store.workspace[32..]) catch |err| {
            error_handling.setError("Failed to decode bech32 nsec: {s}", .{@errorName(err)});
            return error.InvalidNsec;
        };

        if (!mem.eql(u8, result.hrp, "nsec")) {
            error_handling.setError("Invalid nsec: wrong HRP (expected 'nsec', got '{s}')", .{result.hrp});
            return error.InvalidNsec;
        }

        if (result.data.len != 32) {
            error_handling.setError("Invalid nsec: wrong length (expected 32 bytes, got {d})", .{result.data.len});
            return error.InvalidNsec;
        }

        @memcpy(decoded_slice, result.data);
    } else {
        if (nsec.len != 64) {
            error_handling.setError("Hex nsec must be exactly 64 characters (32 bytes)", .{});
            return error.InvalidNsec;
        }

        for (0..32) |i| {
            const hex_offset = i * 2;
            const hex_byte = nsec[hex_offset .. hex_offset + 2];
            decoded_slice[i] = std.fmt.parseInt(u8, hex_byte, 16) catch {
                error_handling.setError("Invalid hex character in nsec at position {d}", .{hex_offset});
                return error.InvalidNsec;
            };
        }
    }

    var is_zero = true;
    for (decoded_slice) |byte| {
        if (byte != 0) {
            is_zero = false;
            break;
        }
    }

    if (is_zero) {
        error_handling.setError("Invalid nsec: scalar is zero", .{});
        return error.InvalidNsec;
    }

    _ = Scalar.fromBytes(decoded_slice.*, .big) catch {
        error_handling.setError("Invalid nsec: scalar not in valid range for secp256k1", .{});
        return error.InvalidNsec;
    };

    @memcpy(store.secp256k1_scalar, decoded_slice);

    store.dirty = true;
}

pub fn getNsec(store: *KeyStore) !void {
    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    @memset(store.workspace, 0);
    defer @memset(store.workspace, 0);

    const encoded = try Bech32.encode("nsec", store.secp256k1_scalar, store.workspace);

    const stdout = std.io.getStdOut().writer();
    try stdout.writeAll(encoded);
    try stdout.writeAll("\n");
}

pub fn getNpub(store: *KeyStore, out: []u8) ![]u8 {
    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    const scalar = Scalar.fromBytes(store.secp256k1_scalar.*, .big) catch {
        error_handling.setError("Invalid scalar", .{});
        return error.InvalidScalar;
    };
    const pubkey_point = Secp256k1.basePoint.mul(scalar.toBytes(.big), .big) catch {
        error_handling.setError("Failed to compute public key", .{});
        return error.PubkeyFailed;
    };

    const pubkey_compressed = pubkey_point.toCompressedSec1();
    var pubkey_xonly: [32]u8 = undefined;
    @memcpy(&pubkey_xonly, pubkey_compressed[1..33]);

    return try Bech32.encode("npub", &pubkey_xonly, out);
}
