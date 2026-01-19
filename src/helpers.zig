// Helper functions for nsec/npub that use KeyStore methods
const std = @import("std");
const fs = std.fs;
const mem = std.mem;
const builtin = @import("builtin");
const crypto = std.crypto;
const Secp256k1 = crypto.ecc.Secp256k1;
const Scalar = Secp256k1.scalar.Scalar;

const Bech32 = @import("bech32").Bech32;
const KeyStore = @import("keystore").KeyStore;
const SecureInput = @import("secure_input").SecureInput;

pub fn createKeyFromNsec(
    secure_input: *SecureInput,
    allocator: mem.Allocator,
    filename: []const u8,
) !*KeyStore {
    if (fs.accessAbsolute(filename, .{})) |_| {
        return error.KeyAlreadyExists;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    // Create new keystore (will prompt for PIN)
    const store = try KeyStore.load(secure_input, allocator, filename);
    errdefer store.destroy();

    // Now prompt for nsec and set it
    try setNsec(store);

    return store;
}

pub fn setNsec(store: *KeyStore) !void {
    @memset(store.user_input, 0);
    defer @memset(store.user_input, 0);

    const prompt = "Enter nsec (bech32 or hex): ";

    // Use the SecureInput instance - note: nsec doesn't need echo disabled
    // but we use it for consistency and it handles cross-platform gracefully
    const nsec_slice = try store.secure_input.getInput(prompt, store.user_input);

    // Trim newlines and whitespace
    var nsec = mem.sliceTo(nsec_slice, '\n');
    while (nsec.len > 0 and (nsec[nsec.len - 1] == ' ' or nsec[nsec.len - 1] == '\t' or nsec[nsec.len - 1] == '\r')) {
        nsec = nsec[0 .. nsec.len - 1];
    }
    while (nsec.len > 0 and (nsec[0] == ' ' or nsec[0] == '\t')) {
        nsec = nsec[1..];
    }
    if (nsec.len == 0) {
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
        const result = Bech32.decode(nsec, store.workspace[32..]) catch {
            return error.InvalidNsec;
        };
        if (!mem.eql(u8, result.hrp, "nsec")) {
            return error.InvalidNsec;
        }
        if (result.data.len != 32) {
            return error.InvalidNsec;
        }
        @memcpy(decoded_slice, result.data);
    } else {
        if (nsec.len != 64) {
            return error.InvalidNsec;
        }
        for (0..32) |i| {
            const hex_offset = i * 2;
            const hex_byte = nsec[hex_offset .. hex_offset + 2];
            decoded_slice[i] = std.fmt.parseInt(u8, hex_byte, 16) catch {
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
        return error.InvalidNsec;
    }

    _ = Scalar.fromBytes(decoded_slice.*, .big) catch {
        return error.InvalidNsec;
    };

    @memcpy(store.secp256k1_scalar, decoded_slice);
    store.dirty = true;
}

pub fn getNsec(store: *KeyStore, secure_input: *SecureInput) !void {
    const was_encrypted = store.encrypted;
    if (was_encrypted) try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    const nsec = try Bech32.encode("nsec", store.secp256k1_scalar, store.workspace);
    //defer store.allocator.free(nsec);

    var output_buf: [256]u8 = undefined;
    const output = try std.fmt.bufPrint(&output_buf, "{s}\n", .{nsec});
    try secure_input.writeOutput(output);
}

pub fn getNpub(store: *KeyStore, out: []u8) ![]u8 {
    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };
    const scalar = Scalar.fromBytes(store.secp256k1_scalar.*, .big) catch {
        return error.InvalidScalar;
    };
    const pubkey_point = Secp256k1.basePoint.mul(scalar.toBytes(.big), .big) catch {
        return error.PubkeyFailed;
    };
    const pubkey_compressed = pubkey_point.toCompressedSec1();
    var pubkey_xonly: [32]u8 = undefined;
    @memcpy(&pubkey_xonly, pubkey_compressed[1..33]);

    return try Bech32.encode("npub", &pubkey_xonly, out);
}
