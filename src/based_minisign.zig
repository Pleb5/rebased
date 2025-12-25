// Minisign-compatible signing using Ed25519 keys from KeyStore
//
// Provides minimal interface for signing hashes and exporting public keys
// in minisign-compatible format. All secrets remain in KeyStore's secure page.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const KeyStore = @import("keystore.zig").KeyStore;
const bip340 = @import("bip340.zig");
const Bech32 = @import("bech32.zig").Bech32;
const helpers = @import("helpers.zig");
const error_handling = @import("error_handling.zig");

const Ed25519 = crypto.sign.Ed25519;

// Minisign signature format constants
const MINISIGN_SIGNATURE_ALGORITHM = "ED";
const MINISIGN_PUBKEY_ALGORITHM = "Ed";

/// Export public key in minisign-compatible format
pub fn getPublicKey(store: *KeyStore, allocator: mem.Allocator) ![]u8 {
    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    try store.deriveEd25519();
    defer store.zeroEd25519();

    // Derive key ID
    var key_id: [8]u8 = undefined;
    var blake2b_state = crypto.hash.blake2.Blake2b512.init(.{});
    blake2b_state.update(store.ed25519_public);
    var pub_hash: [64]u8 = undefined;
    blake2b_state.final(&pub_hash);
    @memcpy(&key_id, pub_hash[0..8]);

    // Build public key blob: algorithm (2) + key_id (8) + pubkey (32) = 42 bytes
    var pubkey_blob: [42]u8 = undefined;
    @memcpy(pubkey_blob[0..2], MINISIGN_PUBKEY_ALGORITHM);
    @memcpy(pubkey_blob[2..10], &key_id);
    @memcpy(pubkey_blob[10..42], store.ed25519_public);

    // Base64 encode
    const encoder = std.base64.standard.Encoder;
    var b64_buf: [64]u8 = undefined;
    const b64 = encoder.encode(&b64_buf, &pubkey_blob);

    // Format key ID as hex for the comment
    //var key_id_hex: [16]u8 = undefined;
    //_ = try std.fmt.bufPrint(&key_id_hex, "{X:0>16}", .{std.mem.readInt(u64, &key_id, .big)});

    var key_id_hex_buf: [16]u8 = undefined;
    const key_id_hex = std.fmt.bufPrint(
        &key_id_hex_buf,
        "{s}",
        .{std.fmt.fmtSliceHexUpper(&key_id)},
    ) catch unreachable;

    // Build output (no RWS prefix - it comes from base64 naturally)
    const result = try std.fmt.allocPrint(
        allocator,
        \\untrusted comment: minisign public key {s}
        \\{s}
        \\
    ,
        .{ key_id_hex, b64 },
    );

    return result;
}

/// Sign a Blake2b-512 hash using the KeyStore's Ed25519 key
pub fn sign(
    store: *KeyStore,
    hash: *const [64]u8,
    sha256_hash: *const [32]u8,
    filename: []const u8,
    tag: []const u8,
    allocator: mem.Allocator,
) ![]u8 {
    const was_encrypted = store.encrypted;
    store.unlock() catch |err| {
        error_handling.setError("Failed to unlock keystore: {s}", .{@errorName(err)});
        return err;
    };
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    store.deriveEd25519() catch |err| {
        error_handling.setError("Failed to derive Ed25519 key: {s}", .{@errorName(err)});
        return err;
    };
    defer store.zeroEd25519();

    const secret_key = Ed25519.SecretKey{ .bytes = store.ed25519_secret.* };
    const public_key = Ed25519.PublicKey{ .bytes = store.ed25519_public.* };
    const keypair = Ed25519.KeyPair{ .secret_key = secret_key, .public_key = public_key };

    // Derive key ID (first 8 bytes of Blake2b hash of public key)
    var key_id: [8]u8 = undefined;
    var blake2b_state = crypto.hash.blake2.Blake2b512.init(.{});
    blake2b_state.update(&public_key.bytes);
    var pub_hash: [64]u8 = undefined;
    blake2b_state.final(&pub_hash);
    @memcpy(&key_id, pub_hash[0..8]);

    // Sign the blake2b hash with Ed25519
    const signature = keypair.sign(hash, null) catch |err| {
        error_handling.setError("Ed25519 signature failed: {s}", .{@errorName(err)});
        return err;
    };
    const sig_bytes = signature.toBytes();

    // Build signature blob: algorithm (2) + key_id (8) + signature (64) = 74 bytes
    var sig_blob: [74]u8 = undefined;
    @memcpy(sig_blob[0..2], MINISIGN_SIGNATURE_ALGORITHM);
    @memcpy(sig_blob[2..10], &key_id);
    @memcpy(sig_blob[10..74], &sig_bytes);

    // Base64 encode the signature blob
    const encoder = std.base64.standard.Encoder;
    var sig_b64_buf: [100]u8 = undefined;
    const sig_b64 = encoder.encode(&sig_b64_buf, &sig_blob);

    // Get npub
    var npub_buf: [64]u8 = undefined;
    const npub = helpers.getNpub(store, &npub_buf) catch |err| {
        error_handling.setError("Failed to get npub: {s}", .{@errorName(err)});
        return err;
    };

    // Sign sha256 hash with BIP-340
    const schnorr_sig_bytes = bip340.sign(store, sha256_hash[0..], allocator) catch |err| {
        error_handling.setError("BIP-340 signature failed: {s}", .{@errorName(err)});
        return err;
    };
    defer allocator.free(schnorr_sig_bytes);

    // Convert schnorr signature to hex (64 bytes -> 128 hex chars)
    var schnorr_sig_hex_buf: [128]u8 = undefined;
    const schnorr_sig_hex = std.fmt.bufPrint(&schnorr_sig_hex_buf, "{s}", .{std.fmt.fmtSliceHexLower(schnorr_sig_bytes)}) catch |err| {
        error_handling.setError("Failed to format schnorr signature: {s}", .{@errorName(err)});
        return err;
    };

    // Build trusted comment with timestamp, filename, npub, and schnorr sig
    const timestamp = std.time.timestamp();

    const trusted_comment = std.fmt.allocPrint(
        allocator,
        "timestamp:{d}\tfile:{s}\thashed\ttag:{s}\tnostr_sig:{s}\tnpub:{s}",
        .{ timestamp, filename, tag, schnorr_sig_hex, npub },
    ) catch |err| {
        error_handling.setError("Failed to format trusted comment: {s}", .{@errorName(err)});
        return err;
    };
    defer allocator.free(trusted_comment);

    // Sign the signature + trusted comment (minisign format)
    const trusted_msg_len = 64 + trusted_comment.len;
    const trusted_msg = allocator.alloc(u8, trusted_msg_len) catch |err| {
        error_handling.setError("Failed to allocate memory for trusted message: {s}", .{@errorName(err)});
        return err;
    };
    defer allocator.free(trusted_msg);
    @memcpy(trusted_msg[0..64], &sig_bytes);
    @memcpy(trusted_msg[64..], trusted_comment);

    const trusted_sig = keypair.sign(trusted_msg, null) catch |err| {
        error_handling.setError("Failed to sign trusted comment: {s}", .{@errorName(err)});
        return err;
    };
    const trusted_sig_bytes = trusted_sig.toBytes();

    // Trusted signature is just raw 64 bytes (no algorithm prefix)
    var trusted_blob: [64]u8 = undefined;
    @memcpy(&trusted_blob, &trusted_sig_bytes);

    // Base64 encode trusted signature
    var trusted_b64_buf: [128]u8 = undefined;
    const trusted_b64 = encoder.encode(&trusted_b64_buf, &trusted_blob);

    // Build final signature output
    const result = std.fmt.allocPrint(
        allocator,
        \\untrusted comment: signature from minisign secret key
        \\{s}
        \\trusted comment: {s}
        \\{s}
        \\
    ,
        .{ sig_b64, trusted_comment, trusted_b64 },
    ) catch |err| {
        error_handling.setError("Failed to format final signature: {s}", .{@errorName(err)});
        return err;
    };

    return result;
}

/// Verify a minisign signature against a Blake2b-512 hash
/// Returns the trusted comment if verification succeeds
pub fn verify(pubkey: *const [32]u8, hash: *const [64]u8, sha256_hash: *const [32]u8, signature: []const u8, allocator: mem.Allocator) ![]const u8 {
    // Find signature and trusted comment lines
    var lines = mem.splitScalar(u8, signature, '\n');
    var sig_line: ?[]const u8 = null;
    var trusted_comment: ?[]const u8 = null;
    var trusted_sig_line: ?[]const u8 = null;

    while (lines.next()) |line| {
        const trimmed = mem.trim(u8, line, &std.ascii.whitespace);
        if (trimmed.len == 0) continue;

        // Check if line starts with base64 (signature lines)
        // Main signature starts with "RU" (base64 of "Ed")
        if (mem.startsWith(u8, trimmed, "RU") or mem.startsWith(u8, trimmed, "RW")) {
            if (sig_line == null) {
                sig_line = trimmed;
            } else if (trusted_comment != null and trusted_sig_line == null) {
                trusted_sig_line = trimmed;
            }
        } else if (mem.startsWith(u8, trimmed, "trusted comment: ")) {
            // Strip the "trusted comment: " prefix
            trusted_comment = trimmed["trusted comment: ".len..];
        } else if (trusted_comment != null and trusted_sig_line == null) {
            // Handle case where trusted signature might not start with RU/RW
            // (it's just raw base64)
            if (sig_line != null) {
                trusted_sig_line = trimmed;
            }
        }
    }

    if (sig_line == null) return error.InvalidSignatureFormat;

    // Base64 decode the signature blob
    var sig_blob: [128]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const decoded_size = try decoder.calcSizeForSlice(sig_line.?);
    try decoder.decode(sig_blob[0..decoded_size], sig_line.?);

    if (decoded_size != 74) return error.InvalidSignatureFormat;

    // Validate algorithm
    if (!mem.eql(u8, sig_blob[0..2], MINISIGN_SIGNATURE_ALGORITHM)) {
        return error.InvalidAlgorithm;
    }

    // Validate key ID (extract from public key)
    var expected_key_id: [8]u8 = undefined;
    var blake2b_state = crypto.hash.blake2.Blake2b512.init(.{});
    blake2b_state.update(pubkey);
    var pub_hash: [64]u8 = undefined;
    blake2b_state.final(&pub_hash);
    @memcpy(&expected_key_id, pub_hash[0..8]);

    if (!mem.eql(u8, sig_blob[2..10], &expected_key_id)) {
        return error.KeyIdMismatch;
    }

    // Extract signature bytes
    var sig_bytes: [64]u8 = undefined;
    @memcpy(&sig_bytes, sig_blob[10..74]);

    // Verify the main signature
    const ed_pubkey = Ed25519.PublicKey{ .bytes = pubkey.* };
    const ed_sig = Ed25519.Signature.fromBytes(sig_bytes);

    try ed_sig.verify(hash, ed_pubkey);

    // Verify trusted comment if present
    if (trusted_comment != null and trusted_sig_line != null) {
        // Decode trusted signature (raw 64-byte signature, no algorithm prefix)
        var trusted_sig_bytes: [64]u8 = undefined;
        const trusted_decoded_size = try decoder.calcSizeForSlice(trusted_sig_line.?);

        if (trusted_decoded_size != 64) return error.InvalidSignatureFormat;

        try decoder.decode(&trusted_sig_bytes, trusted_sig_line.?);

        // Build the message that was signed: signature_bytes || trusted_comment
        const msg_len = 64 + trusted_comment.?.len;
        const msg = try allocator.alloc(u8, msg_len);
        defer allocator.free(msg);

        @memcpy(msg[0..64], &sig_bytes);
        @memcpy(msg[64..], trusted_comment.?);

        const trusted_ed_sig = Ed25519.Signature.fromBytes(trusted_sig_bytes);
        try trusted_ed_sig.verify(msg, ed_pubkey);

        // Extract npub and nostr_sig from trusted comment
        var nostr_sig: ?[]const u8 = null;
        var npub: ?[]const u8 = null;
        var fields = mem.splitScalar(u8, trusted_comment.?, '\t');
        while (fields.next()) |field| {
            if (mem.startsWith(u8, field, "nostr_sig:")) {
                nostr_sig = field["nostr_sig:".len..];
            } else if (mem.startsWith(u8, field, "npub:")) {
                npub = field["npub:".len..];
            }
        }

        if (nostr_sig != null and npub != null) {
            // Decode npub to get secp256k1 public key
            var nostr_pubkey_buf: [32]u8 = undefined;
            const decoded = Bech32.decode(npub.?, &nostr_pubkey_buf) catch |err| {
                error_handling.setError("Failed to decode npub: {s}", .{@errorName(err)});
                return error.InvalidNpub;
            };

            if (decoded.data.len != 32) {
                error_handling.setError("Invalid npub: wrong pubkey length", .{});
                return error.InvalidNpub;
            }

            const nostr_pubkey: *const [32]u8 = @ptrCast(decoded.data.ptr);

            // Decode hex signature (128 hex chars -> 64 bytes)
            if (nostr_sig.?.len != 128) {
                error_handling.setError("Invalid nostr signature length: {d}", .{nostr_sig.?.len});
                return error.InvalidNostrSignature;
            }

            var schnorr_sig_bytes: [64]u8 = undefined;
            _ = std.fmt.hexToBytes(&schnorr_sig_bytes, nostr_sig.?) catch {
                error_handling.setError("Failed to decode nostr signature hex", .{});
                return error.InvalidNostrSignature;
            };

            // Verify BIP-340 signature using the decoded nostr pubkey
            if (!bip340.verify(nostr_pubkey, sha256_hash, &schnorr_sig_bytes)) {
                error_handling.setError("Nostr (BIP-340) signature verification failed", .{});
                return error.NostrSignatureVerificationFailed;
            }
        }

        // Return a copy of the trusted comment
        return try allocator.dupe(u8, trusted_comment.?);
    }

    // No trusted comment found
    return try allocator.dupe(u8, "");
}
