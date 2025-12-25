// Test Suite for Based Nostr Key Management
//
// This test suite is organized into several categories:
//
// 1. **Cryptographic Correctness**: Tests for sign/verify round trips
//    - BIP-340 signature generation and verification
//    - Ed25519 key derivation for SSH
//    - SSH signature format compliance
//
// 2. **KeyStore Security**: Tests for secure memory handling
//    - Encryption/decryption with ChaCha20-Poly1305
//    - Memory locking and zeroing
//    - Secure PIN input handling
//
// 3. **Persistence**: Tests for secure file I/O
//    - Atomic writes with .tmp files
//    - Key recovery from encrypted storage
//    - Email storage and encryption
//
// 4. **Integration**: End-to-end workflow tests
//    - Complete key generation, storage, and retrieval
//    - Real Nostr event signing
//
// Test vectors are embedded directly in the code to ensure tests
// run without external dependencies.

const std = @import("std");
const testing = std.testing;
const crypto = std.crypto;
const mem = std.mem;
const fs = std.fs;

const KeyStore = @import("keystore.zig").KeyStore;
const KeyFile = @import("keystore.zig").KeyFile;

const Bech32 = @import("bech32.zig").Bech32;
const bip340 = @import("bip340.zig");
const ssh = @import("ssh.zig");
const minisign = @import("based_minisign.zig");

const Secp256k1 = crypto.ecc.Secp256k1;
const Scalar = Secp256k1.scalar.Scalar;

// ============================================================================
// Cryptographic Correctness Tests
// ============================================================================

test "round trip key generation and signing" {
    const allocator = testing.allocator;

    const test_filename = "test_keyfile.dat";

    var store = try KeyStore.loadWithPin(allocator, test_filename, "testpin123");
    defer {
        store.deleteFiles();
        store.destroy();
    }

    try store.generateKey();
    try store.save();

    const message = "Hello, World!";
    var msg_hash: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash(message, &msg_hash, .{});

    const sig = try bip340.sign(store, &msg_hash, allocator);
    defer allocator.free(sig);

    try testing.expect(sig.len == 64);

    const ssh_sig = try ssh.sign(store, message, "file", allocator);
    defer allocator.free(ssh_sig);

    try testing.expect(ssh_sig.len > 64);

    var npub_buf: [100]u8 = undefined;
    const npub = try getNpub(store, &npub_buf);

    try testing.expect(npub.len > 0);
    try testing.expect(mem.startsWith(u8, npub, "npub1"));
}

// ============================================================================
// KeyStore Security Tests
// ============================================================================

test "key persistence round trip" {
    const allocator = testing.allocator;

    const test_filename = "test_persist.dat";

    var store1 = try KeyStore.loadWithPin(allocator, test_filename, "testpin456");
    try store1.generateKey();

    try store1.unlock();
    var original_key: [32]u8 = undefined;
    @memcpy(&original_key, store1.secp256k1_scalar);
    _ = try store1.lock();

    try store1.save();
    store1.destroy();

    var store2 = try KeyStore.loadWithPin(allocator, test_filename, "testpin456");
    defer {
        store2.deleteFiles();
        store2.destroy();
    }

    try store2.unlock();
    defer _ = store2.lock() catch unreachable;

    try testing.expectEqualSlices(u8, &original_key, store2.secp256k1_scalar);
}

test "encryption/decryption in place" {
    var store = try KeyStore.init(testing.allocator);
    defer store.deinit();

    const test_data = "This is a test secret key!!!!!!!!";
    @memcpy(store.secp256k1_scalar, test_data[0..32]);

    crypto.random.bytes(store.nonce);

    const test_pin = "test_pin_key_32_bytes_long!!!";
    @memcpy(store.pin_key[0..29], test_pin);
    @memset(store.pin_key[29..32], '!');

    var original: [32]u8 = undefined;
    @memcpy(&original, store.secp256k1_scalar);

    _ = try store.lock();
    try testing.expect(store.encrypted);
    try testing.expect(!mem.eql(u8, store.secp256k1_scalar, &original));

    try store.unlock();
    try testing.expect(!store.encrypted);
    try testing.expectEqualSlices(u8, &original, store.secp256k1_scalar);
}

test "argon2 key derivation" {
    const pin = "test1234";
    var salt: [32]u8 = undefined;
    @memset(&salt, 0x42);

    var key1: [32]u8 = undefined;
    var key2: [32]u8 = undefined;
    try KeyStore.deriveKey(pin, salt, &key1);
    try KeyStore.deriveKey(pin, salt, &key2);

    try testing.expectEqualSlices(u8, &key1, &key2);

    @memset(&salt, 0x43);
    var key3: [32]u8 = undefined;
    try KeyStore.deriveKey(pin, salt, &key3);
    try testing.expect(!mem.eql(u8, &key1, &key3));
}

test "ssh signature packet format" {
    const allocator = testing.allocator;

    const test_filename = "test_ssh.dat";

    var store = try KeyStore.loadWithPin(allocator, test_filename, "testpin789");
    defer {
        store.deleteFiles();
        store.destroy();
    }

    try store.generateKey();

    const payload = "test payload for ssh signing";
    const armored = try ssh.sign(store, payload, "file", allocator);
    defer allocator.free(armored);

    try testing.expect(mem.startsWith(u8, armored, "-----BEGIN SSH SIGNATURE-----"));
    try testing.expect(mem.indexOf(u8, armored, "-----END SSH SIGNATURE-----") != null);

    var pubkey_buf: [200]u8 = undefined;
    const pubkey = try ssh.getPublicKey(store, &pubkey_buf);

    try testing.expect(mem.startsWith(u8, pubkey, "ssh-ed25519 "));
}

test "ed25519 derivation and zeroing" {
    var store = try KeyStore.init(testing.allocator);
    defer store.deinit();

    crypto.random.bytes(store.secp256k1_scalar);
    crypto.random.bytes(store.nonce);

    const test_pin = "test_pin_key_32_bytes_long!!!";
    @memcpy(store.pin_key[0..29], test_pin);
    @memset(store.pin_key[29..32], '!');

    try testing.expect(!store.ed25519_derived);

    try store.deriveEd25519();
    try testing.expect(store.ed25519_derived);

    var is_zero = true;
    for (store.ed25519_public.*) |byte| {
        if (byte != 0) {
            is_zero = false;
            break;
        }
    }
    try testing.expect(!is_zero);

    store.zeroEd25519();
    try testing.expect(!store.ed25519_derived);

    is_zero = true;
    for (store.ed25519_seed.*) |byte| {
        if (byte != 0) {
            is_zero = false;
            break;
        }
    }
    try testing.expect(is_zero);

    is_zero = true;
    for (store.ed25519_secret.*) |byte| {
        if (byte != 0) {
            is_zero = false;
            break;
        }
    }
    try testing.expect(is_zero);
}

test "pin input in secure page" {
    var store = try KeyStore.init(testing.allocator);
    defer store.deinit();

    const pin_start = @intFromPtr(store.pin_input);
    const page_start = @intFromPtr(store.secure_page.ptr);
    const page_end = page_start + 4096;

    try testing.expect(pin_start >= page_start);
    try testing.expect(pin_start + 256 <= page_end);

    @memset(store.pin_input, 0xFF);
    store.zeroPinInput();

    for (store.pin_input) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

test "email storage and encryption" {
    const allocator = testing.allocator;

    const test_filename = "test_email.dat";

    var store = try KeyStore.loadWithPin(allocator, test_filename, "testpin999");

    try store.generateKey();

    const test_email = "test@example.com";
    try store.setEmail(test_email);

    try store.save();
    store.destroy();

    var store2 = try KeyStore.loadWithPin(allocator, test_filename, "testpin999");
    defer {
        store2.deleteFiles();
        store2.destroy();
    }

    var email_buf: [257]u8 = undefined;
    const retrieved_email = try store2.getEmail(&email_buf);

    try testing.expectEqualStrings(test_email, retrieved_email);
}

test "BIP-340 signature and verification" {
    const allocator = testing.allocator;

    const test_filename = "test_bip340.dat";

    var store = try KeyStore.loadWithPin(allocator, test_filename, "testbip340");
    defer {
        store.deleteFiles();
        store.destroy();
    }

    try store.generateKey();

    var msg_hash: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash("test message for BIP-340", &msg_hash, .{});

    const signature = try bip340.sign(store, &msg_hash, allocator);
    defer allocator.free(signature);

    try testing.expectEqual(@as(usize, 64), signature.len);

    try store.unlock();
    const scalar = try Scalar.fromBytes(store.secp256k1_scalar.*, .big);
    const P = try Secp256k1.basePoint.mul(scalar.toBytes(.big), .big);
    const P_compressed = P.toCompressedSec1();
    var pubkey: [32]u8 = undefined;
    @memcpy(&pubkey, P_compressed[1..33]);
    _ = try store.lock();

    const sig_array: *const [64]u8 = @ptrCast(signature.ptr);
    const is_valid = bip340.verify(&pubkey, &msg_hash, sig_array);

    try testing.expect(is_valid);

    var wrong_hash: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash("wrong message", &wrong_hash, .{});
    const is_invalid = bip340.verify(&pubkey, &wrong_hash, sig_array);

    try testing.expect(!is_invalid);
}

test "BIP-340 round trip with real Nostr data" {
    const allocator = testing.allocator;

    const test_filename = "test_bip340_nostr.dat";

    var store = try KeyStore.loadWithPin(allocator, test_filename, "testbip340nostr");
    defer {
        store.deleteFiles();
        store.destroy();
    }

    const nsec = "nsec1fhdfeeppyjp3fxn62ssfn20j7d9utua5xryfgxlf8wm0gdraa34q86nlg7";

    try store.unlock();
    @memset(store.workspace, 0);

    const result = try Bech32.decode(nsec, store.workspace[32..]);
    try testing.expectEqualStrings("nsec", result.hrp);
    try testing.expectEqual(@as(usize, 32), result.data.len);

    @memcpy(store.secp256k1_scalar, result.data);

    @memset(store.workspace, 0);

    const scalar = try Scalar.fromBytes(store.secp256k1_scalar.*, .big);
    const P = try Secp256k1.basePoint.mul(scalar.toBytes(.big), .big);
    const P_compressed = P.toCompressedSec1();
    var pubkey: [32]u8 = undefined;
    @memcpy(&pubkey, P_compressed[1..33]);

    var expected_pubkey: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_pubkey, "0b047ae9aa98d098e9b8cb6e2c0b66392ad44cd1162bc224d7d8eba90130f2ca");

    try testing.expectEqualSlices(u8, &expected_pubkey, &pubkey);

    var msg_hash: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&msg_hash, "625d767a5a765d7123b196aac051ac6db28a2ded492891ad5d1efe47891825a6");

    _ = try store.lock();

    const signature = try bip340.sign(store, &msg_hash, allocator);
    defer allocator.free(signature);

    try testing.expectEqual(@as(usize, 64), signature.len);

    const sig_array: *const [64]u8 = @ptrCast(signature.ptr);
    const is_valid = bip340.verify(&pubkey, &msg_hash, sig_array);

    try testing.expect(is_valid);
}

// Helper function for npub (used in tests)
fn getNpub(store: *KeyStore, out: []u8) ![]u8 {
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
