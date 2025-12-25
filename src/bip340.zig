const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const KeyStore = @import("keystore.zig").KeyStore;
const error_handling = @import("error_handling.zig");

const Secp256k1 = crypto.ecc.Secp256k1;
const Scalar = Secp256k1.scalar.Scalar;

pub fn taggedHash(tag: []const u8, msg: []const u8) [32]u8 {
    var tag_hash: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash(tag, &tag_hash, .{});

    var hasher = crypto.hash.sha2.Sha256.init(.{});
    hasher.update(&tag_hash);
    hasher.update(&tag_hash);
    hasher.update(msg);
    hasher.final(&tag_hash);
    return tag_hash;
}

pub fn sign(store: *KeyStore, msg_hash: []const u8, allocator: mem.Allocator) ![]u8 {
    if (msg_hash.len != 32) {
        error_handling.setError("Message hash must be exactly 32 bytes", .{});
        return error.InvalidMessageHash;
    }

    const was_encrypted = store.encrypted;
    try store.unlock();
    defer if (was_encrypted) {
        _ = store.lock() catch {};
    };

    const d_bytes = store.secp256k1_scalar.*;
    const d0 = try Scalar.fromBytes(d_bytes, .big);
    const P = try Secp256k1.basePoint.mulPublic(d0.toBytes(.big), .big);

    // Check if P.y is odd, if so negate d
    var d = d0;
    if (P.affineCoordinates().y.isOdd()) {
        d = d.neg();
    }

    // Generate auxiliary randomness
    var aux_rand: [32]u8 = undefined;
    crypto.random.bytes(&aux_rand);

    // t = d XOR tagged_hash("BIP0340/aux", aux_rand)
    const aux_hash = taggedHash("BIP0340/aux", &aux_rand);
    var t: [32]u8 = undefined;
    for (d.toBytes(.big), 0..) |byte, i| {
        t[i] = byte ^ aux_hash[i];
    }

    // Build data for nonce: t || px || msg
    var nonce_data: [96]u8 = undefined;
    @memcpy(nonce_data[0..32], &t);
    @memcpy(nonce_data[32..64], P.toCompressedSec1()[1..]);
    @memcpy(nonce_data[64..96], msg_hash);

    // k0 = tagged_hash("BIP0340/nonce", nonce_data)
    const k0 = taggedHash("BIP0340/nonce", &nonce_data);
    var k = try Scalar.fromBytes(k0, .big);

    // Compute R = k·G
    var R = try Secp256k1.basePoint.mul(k0, .big);

    // If R.y is odd, negate k
    if (R.affineCoordinates().y.isOdd()) {
        k = k.neg();
    }

    // Build challenge data: r || px || msg
    var challenge_data: [96]u8 = undefined;
    @memcpy(challenge_data[0..32], R.toCompressedSec1()[1..]);
    @memcpy(challenge_data[32..64], P.toCompressedSec1()[1..]);
    @memcpy(challenge_data[64..96], msg_hash);

    // e = tagged_hash("BIP0340/challenge", challenge_data)
    const e_bytes = taggedHash("BIP0340/challenge", &challenge_data);
    const e = try Scalar.fromBytes(e_bytes, .big);

    // s = (k + e·d) mod n
    const s = k.add(e.mul(d));

    // Return signature as r || s
    const sig = try allocator.alloc(u8, 64);
    @memcpy(sig[0..32], R.toCompressedSec1()[1..]);
    @memcpy(sig[32..64], &s.toBytes(.big));

    return sig;
}

pub fn verify(pubkey: *const [32]u8, msg_hash: *const [32]u8, signature: *const [64]u8) bool {
    // Extract r and s from signature
    const r = signature[0..32].*;
    const s = signature[32..64].*;

    // Parse s as a scalar
    const s_scalar = Scalar.fromBytes(s, .big) catch return false;

    // Reconstruct P from x-coordinate (assume even y)
    const Px = Secp256k1.Fe.fromBytes(pubkey.*, .big) catch return false;
    const Py = Secp256k1.recoverY(Px, false) catch return false;
    const P = Secp256k1.fromAffineCoordinates(.{ .x = Px, .y = Py }) catch return false;

    // Compute challenge: e = tagged_hash("BIP0340/challenge", r || pubkey || msg)
    var challenge_data: [96]u8 = undefined;
    @memcpy(challenge_data[0..32], &r);
    @memcpy(challenge_data[32..64], pubkey);
    @memcpy(challenge_data[64..96], msg_hash);

    const e_bytes = taggedHash("BIP0340/challenge", &challenge_data);
    const e = Scalar.fromBytes(e_bytes, .big) catch return false;

    // Compute R = s·G - e·P
    const sG = Secp256k1.basePoint.mulPublic(s_scalar.toBytes(.big), .big) catch return false;
    const eP = P.mul(e.toBytes(.big), .big) catch return false;
    const R_computed = sG.sub(eP);

    // Check that R.y is even
    if (R_computed.affineCoordinates().y.isOdd()) {
        return false;
    }

    // Parse r as a field element
    const r_fe = Secp256k1.Fe.fromBytes(r, .big) catch return false;

    // Check that R.x == r
    return R_computed.affineCoordinates().x.equivalent(r_fe);
}
