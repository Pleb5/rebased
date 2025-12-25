const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const KeyStore = @import("keystore.zig").KeyStore;

const Ed25519 = crypto.sign.Ed25519;

pub fn sign(store: *KeyStore, payload: []const u8, namespace: []const u8, allocator: mem.Allocator) ![]u8 {
    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    try store.deriveEd25519();
    defer store.zeroEd25519();

    // Create keypair from secret/public in secure page
    const secret_key = Ed25519.SecretKey{ .bytes = store.ed25519_secret.* };
    const public_key = Ed25519.PublicKey{ .bytes = store.ed25519_public.* };
    const keypair = Ed25519.KeyPair{ .secret_key = secret_key, .public_key = public_key };

    // Constants per spec
    const magic = "SSHSIG";
    const sig_version: u32 = 0x01;
    const public_key_alg = "ssh-ed25519";
    const reserved = "";
    const hash_alg = "sha512";

    // Build the public key string (SSH wire format)
    const pubkey_str_size = 4 + public_key_alg.len + 4 + 32;
    const pubkey_str = try allocator.alloc(u8, pubkey_str_size);
    defer allocator.free(pubkey_str);
    var pk_pos: usize = 0;

    mem.writeInt(u32, pubkey_str[pk_pos..][0..4], @intCast(public_key_alg.len), .big);
    pk_pos += 4;
    @memcpy(pubkey_str[pk_pos .. pk_pos + public_key_alg.len], public_key_alg);
    pk_pos += public_key_alg.len;

    mem.writeInt(u32, pubkey_str[pk_pos..][0..4], 32, .big);
    pk_pos += 4;
    @memcpy(pubkey_str[pk_pos .. pk_pos + 32], store.ed25519_public);

    // Hash the payload
    var hash: [64]u8 = undefined;
    crypto.hash.sha2.Sha512.hash(payload, &hash, .{});

    // Build the data to be signed per spec:
    // MAGIC_PREAMBLE || namespace || reserved || hash_algorithm || H(message)
    const sign_data_size = 6 + 4 + namespace.len + 4 + reserved.len + 4 + hash_alg.len + 4 + hash.len;
    const to_sign = try allocator.alloc(u8, sign_data_size);
    defer allocator.free(to_sign);
    var sign_pos: usize = 0;

    // Magic preamble
    @memcpy(to_sign[sign_pos .. sign_pos + 6], magic);
    sign_pos += 6;

    // Namespace (string with length prefix)
    mem.writeInt(u32, to_sign[sign_pos..][0..4], @intCast(namespace.len), .big);
    sign_pos += 4;
    @memcpy(to_sign[sign_pos .. sign_pos + namespace.len], namespace);
    sign_pos += namespace.len;

    // Reserved (string with length prefix)
    mem.writeInt(u32, to_sign[sign_pos..][0..4], @intCast(reserved.len), .big);
    sign_pos += 4;

    // Hash algorithm (string with length prefix)
    mem.writeInt(u32, to_sign[sign_pos..][0..4], @intCast(hash_alg.len), .big);
    sign_pos += 4;
    @memcpy(to_sign[sign_pos .. sign_pos + hash_alg.len], hash_alg);
    sign_pos += hash_alg.len;

    // H(message) (string with length prefix)
    mem.writeInt(u32, to_sign[sign_pos..][0..4], @intCast(hash.len), .big);
    sign_pos += 4;
    @memcpy(to_sign[sign_pos .. sign_pos + hash.len], &hash);

    // Sign the constructed data
    const sig = try keypair.sign(to_sign, null);
    const sig_bytes = sig.toBytes();

    // Build the signature string (SSH wire format)
    const sig_str_size = 4 + public_key_alg.len + 4 + sig_bytes.len;
    const sig_str = try allocator.alloc(u8, sig_str_size);
    defer allocator.free(sig_str);
    var sig_pos: usize = 0;

    mem.writeInt(u32, sig_str[sig_pos..][0..4], @intCast(public_key_alg.len), .big);
    sig_pos += 4;
    @memcpy(sig_str[sig_pos .. sig_pos + public_key_alg.len], public_key_alg);
    sig_pos += public_key_alg.len;

    mem.writeInt(u32, sig_str[sig_pos..][0..4], @intCast(sig_bytes.len), .big);
    sig_pos += 4;
    @memcpy(sig_str[sig_pos .. sig_pos + sig_bytes.len], &sig_bytes);

    // Build the blob per spec:
    // MAGIC_PREAMBLE || SIG_VERSION || publickey || namespace || reserved || hash_algorithm || signature
    const blob_size = 6 + 4 + 4 + pubkey_str_size + 4 + namespace.len + 4 + reserved.len + 4 + hash_alg.len + 4 + sig_str_size;
    const blob = try allocator.alloc(u8, blob_size);
    defer allocator.free(blob);
    var pos: usize = 0;

    // Magic preamble
    @memcpy(blob[pos .. pos + 6], magic);
    pos += 6;

    // Version
    mem.writeInt(u32, blob[pos..][0..4], sig_version, .big);
    pos += 4;

    // Public key (string with length prefix)
    mem.writeInt(u32, blob[pos..][0..4], @intCast(pubkey_str_size), .big);
    pos += 4;
    @memcpy(blob[pos .. pos + pubkey_str_size], pubkey_str);
    pos += pubkey_str_size;

    // Namespace (string with length prefix)
    mem.writeInt(u32, blob[pos..][0..4], @intCast(namespace.len), .big);
    pos += 4;
    @memcpy(blob[pos .. pos + namespace.len], namespace);
    pos += namespace.len;

    // Reserved (string with length prefix)
    mem.writeInt(u32, blob[pos..][0..4], @intCast(reserved.len), .big);
    pos += 4;

    // Hash algorithm (string with length prefix)
    mem.writeInt(u32, blob[pos..][0..4], @intCast(hash_alg.len), .big);
    pos += 4;
    @memcpy(blob[pos .. pos + hash_alg.len], hash_alg);
    pos += hash_alg.len;

    // Signature (string with length prefix)
    mem.writeInt(u32, blob[pos..][0..4], @intCast(sig_str_size), .big);
    pos += 4;
    @memcpy(blob[pos .. pos + sig_str_size], sig_str);

    // Base64 encode
    const encoder = std.base64.standard.Encoder;
    const encoded_len = encoder.calcSize(blob.len);

    const begin_line = "-----BEGIN SSH SIGNATURE-----\n";
    const end_line = "-----END SSH SIGNATURE-----\n";

    const lines_needed = (encoded_len + 75) / 76;
    const total_armored_size = begin_line.len + encoded_len + lines_needed + end_line.len;

    const armored = try allocator.alloc(u8, total_armored_size);
    pos = 0;

    @memcpy(armored[pos .. pos + begin_line.len], begin_line);
    pos += begin_line.len;

    const temp_encoded = try allocator.alloc(u8, encoded_len);
    defer allocator.free(temp_encoded);
    const encoded = encoder.encode(temp_encoded, blob);

    var enc_pos: usize = 0;
    while (enc_pos < encoded.len) {
        const chunk_len = @min(76, encoded.len - enc_pos);
        @memcpy(armored[pos .. pos + chunk_len], encoded[enc_pos .. enc_pos + chunk_len]);
        pos += chunk_len;
        armored[pos] = '\n';
        pos += 1;
        enc_pos += chunk_len;
    }

    @memcpy(armored[pos .. pos + end_line.len], end_line);
    pos += end_line.len;

    return armored[0..pos];
}

pub fn signForAgent(store: *KeyStore, data: []const u8, allocator: mem.Allocator) ![]u8 {
    // Sign data for SSH agent protocol
    // Returns raw Ed25519 signature (64 bytes) without SSH wire format wrapping
    // This is used by the SSH agent to sign authentication challenges

    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    try store.deriveEd25519();
    defer store.zeroEd25519();

    // Create keypair from secret/public in secure page
    const secret_key = Ed25519.SecretKey{ .bytes = store.ed25519_secret.* };
    const public_key = Ed25519.PublicKey{ .bytes = store.ed25519_public.* };
    const keypair = Ed25519.KeyPair{ .secret_key = secret_key, .public_key = public_key };

    // Sign the data directly
    const sig = try keypair.sign(data, null);
    const sig_bytes = sig.toBytes();

    // Return a copy of the signature
    const result = try allocator.alloc(u8, 64);
    @memcpy(result, &sig_bytes);

    return result;
}

pub fn getRawPublicKey(store: *KeyStore, out: *[32]u8) !void {
    // Get raw Ed25519 public key (32 bytes) for SSH agent protocol
    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    try store.deriveEd25519();
    defer store.zeroEd25519();

    @memcpy(out, store.ed25519_public);
}

pub fn getPublicKey(store: *KeyStore, out: []u8) ![]u8 {
    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    try store.deriveEd25519();
    defer store.zeroEd25519();

    const identifier = "ssh-ed25519";

    var key_blob: [4 + 11 + 4 + 32]u8 = undefined;
    var pos: usize = 0;

    mem.writeInt(u32, key_blob[pos..][0..4], @intCast(identifier.len), .big);
    pos += 4;
    @memcpy(key_blob[pos .. pos + identifier.len], identifier);
    pos += identifier.len;

    mem.writeInt(u32, key_blob[pos..][0..4], 32, .big);
    pos += 4;
    @memcpy(key_blob[pos .. pos + 32], store.ed25519_public);

    const encoder = std.base64.standard.Encoder;
    const encoded_len = encoder.calcSize(key_blob.len);

    if (out.len < identifier.len + 1 + encoded_len) {
        return error.BufferTooSmall;
    }

    @memcpy(out[0..identifier.len], identifier);
    out[identifier.len] = ' ';
    const encoded = encoder.encode(out[identifier.len + 1 ..], &key_blob);

    return out[0 .. identifier.len + 1 + encoded.len];
}
