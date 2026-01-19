// Tests for Minisign-compatible signing functionality

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const crypto = std.crypto;

const based = @import("based");
const KeyStore = based.keystore.KeyStore;
const minisign = based.minisign;
const SecureInput = based.SecureInput;

test "cr:minisign:01 Minisign: Sign and verify round-trip" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    // Create a keystore with a key
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();

    try store.generateKey();

    // Create test hashes from the same data
    const test_data = "test data for signing";

    // Blake2b-512 hash for minisign
    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    // SHA-256 hash for BIP-340
    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    // Sign the hashes
    const signature = try minisign.sign(&store, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(signature);

    // Verify signature format
    try testing.expect(mem.indexOf(u8, signature, "untrusted comment:") != null);
    try testing.expect(mem.indexOf(u8, signature, "RU") != null); // Ed25519 signatures start with RU
    try testing.expect(mem.indexOf(u8, signature, "trusted comment:") != null);
    try testing.expect(mem.indexOf(u8, signature, "nostr_sig:") != null);
    try testing.expect(mem.indexOf(u8, signature, "npub:") != null);

    // Get public key
    var pubkey: [32]u8 = undefined;
    try store.deriveEd25519();
    @memcpy(&pubkey, store.ed25519_public);
    store.zeroEd25519();

    // Verify the signature - should return the trusted comment
    const trusted_comment = try minisign.verify(&pubkey, &hash, &sha256_hash, signature, allocator);
    defer allocator.free(trusted_comment);

    // Trusted comment should contain our metadata
    try testing.expect(mem.indexOf(u8, trusted_comment, "testfile.txt") != null);
    try testing.expect(mem.indexOf(u8, trusted_comment, "Test Tag") != null);
}

test "cr:minisign:02 Minisign: Verify fails with wrong hash" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();

    try store.generateKey();

    // Create initial hashes
    const test_data = "original data";

    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash1: [64]u8 = undefined;
    hasher_blake.final(&hash1);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash1: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash1);

    // Sign with first hashes
    const signature = try minisign.sign(&store, &hash1, &sha256_hash1, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(signature);

    // Create different hashes
    const different_data = "different data";

    var hasher_blake2 = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake2.update(different_data);
    var hash2: [64]u8 = undefined;
    hasher_blake2.final(&hash2);

    var hasher_sha2 = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha2.update(different_data);
    var sha256_hash2: [32]u8 = undefined;
    hasher_sha2.final(&sha256_hash2);

    // Get public key
    var pubkey: [32]u8 = undefined;
    try store.deriveEd25519();
    @memcpy(&pubkey, store.ed25519_public);
    store.zeroEd25519();

    // Should fail with signature verification error
    const result = minisign.verify(&pubkey, &hash2, &sha256_hash2, signature, allocator);
    try testing.expectError(error.SignatureVerificationFailed, result);
}

test "cr:minisign:03 Minisign: Verify fails with wrong public key (detected via key ID)" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store1 = try KeyStore.init(&secure_input, allocator);
    defer store1.deinit();
    try store1.generateKey();

    var store2 = try KeyStore.init(&secure_input, allocator);
    defer store2.deinit();
    try store2.generateKey();

    // Create hashes
    const test_data = "test data";

    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    // Sign with first key
    const signature = try minisign.sign(&store1, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(signature);

    // Get public key from second key (wrong key)
    var wrong_pubkey: [32]u8 = undefined;
    try store2.deriveEd25519();
    @memcpy(&wrong_pubkey, store2.ed25519_public);
    store2.zeroEd25519();

    // Should fail with key ID mismatch
    const result = minisign.verify(&wrong_pubkey, &hash, &sha256_hash, signature, allocator);
    try testing.expectError(error.KeyIdMismatch, result);
}

test "cr:minisign:04 Minisign: Public key format" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();

    try store.generateKey();

    const pubkey_output = try minisign.getPublicKey(&store, allocator);
    defer allocator.free(pubkey_output);

    // Check format
    try testing.expect(mem.indexOf(u8, pubkey_output, "untrusted comment: minisign public key") != null);
    try testing.expect(mem.indexOf(u8, pubkey_output, "RW") != null);

    // Verify it contains valid base64 after the comment
    var lines = mem.splitScalar(u8, pubkey_output, '\n');
    _ = lines.next(); // skip comment line
    const key_line = lines.next().?;
    const trimmed = mem.trim(u8, key_line, &std.ascii.whitespace);

    try testing.expect(mem.startsWith(u8, trimmed, "RW"));

    // Should be able to base64 decode it
    var decode_buf: [128]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const decoded_size = try decoder.calcSizeForSlice(trimmed);
    try decoder.decode(decode_buf[0..decoded_size], trimmed);

    // Should be 42 bytes: 2 (algo) + 8 (key_id) + 32 (pubkey)
    try testing.expectEqual(@as(usize, 42), decoded_size);
}

test "cr:minisign:05 Minisign: Same key produces same public key output" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();

    try store.generateKey();

    const pubkey1 = try minisign.getPublicKey(&store, allocator);
    defer allocator.free(pubkey1);

    const pubkey2 = try minisign.getPublicKey(&store, allocator);
    defer allocator.free(pubkey2);

    // Should be identical
    try testing.expectEqualSlices(u8, pubkey1, pubkey2);
}

test "cr:minisign:06 Minisign: Different keys produce different signatures" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store1 = try KeyStore.init(&secure_input, allocator);
    defer store1.deinit();
    try store1.generateKey();

    var store2 = try KeyStore.init(&secure_input, allocator);
    defer store2.deinit();
    try store2.generateKey();

    // Same test data and hashes
    const test_data = "test data";

    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    const sig1 = try minisign.sign(&store1, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(sig1);

    const sig2 = try minisign.sign(&store2, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(sig2);

    // Signatures should be different
    try testing.expect(!mem.eql(u8, sig1, sig2));
}

test "cr:minisign:07 Minisign: Signature contains key ID" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();

    try store.generateKey();

    // Get public key to extract key ID
    const pubkey_output = try minisign.getPublicKey(&store, allocator);
    defer allocator.free(pubkey_output);

    // Extract key ID from public key (it's in the comment as hex)
    const key_id_start = mem.indexOf(u8, pubkey_output, "minisign public key ").? + 20;
    const key_id_end = mem.indexOfScalarPos(u8, pubkey_output, key_id_start, '\n').?;
    const key_id_from_pub = pubkey_output[key_id_start..key_id_end];

    // Create hashes and sign
    const test_data = "test data";

    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    const signature = try minisign.sign(&store, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(signature);

    // Extract signature blob and decode to check key ID matches
    var lines = mem.splitScalar(u8, signature, '\n');
    _ = lines.next(); // skip untrusted comment
    const sig_line = lines.next().?;
    const trimmed = mem.trim(u8, sig_line, &std.ascii.whitespace);

    var sig_blob: [128]u8 = undefined;
    const decoder = std.base64.standard.Decoder;
    const decoded_size = try decoder.calcSizeForSlice(trimmed);
    try decoder.decode(sig_blob[0..decoded_size], trimmed);

    // Key ID is at bytes 2-10
    const sig_key_id = sig_blob[2..10];

    // Convert to hex for comparison (uppercase to match getPublicKey format)
    var sig_key_id_hex_buf: [16]u8 = undefined;
    const sig_key_id_hex = std.fmt.bufPrint(&sig_key_id_hex_buf, "{s}", .{std.fmt.fmtSliceHexUpper(sig_key_id)}) catch unreachable;

    // Should match
    try testing.expectEqualSlices(u8, key_id_from_pub, sig_key_id_hex);
}

test "cr:minisign:08 Minisign: Key persists across encrypt/decrypt" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();

    try store.generateKey();

    // Create hashes
    const test_data = "test data";

    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    // Get first signature
    const sig1 = try minisign.sign(&store, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(sig1);

    // Lock and unlock
    _ = try store.lock();
    try store.unlock();

    // Get second signature with same hash
    const sig2 = try minisign.sign(&store, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(sig2);

    // Signatures should be identical (Ed25519 signatures are deterministic)
    // Note: The timestamp will differ, so we can't compare the full signatures
    // Instead, extract and compare just the main signature part (not the trusted comment)
    var lines1 = mem.splitScalar(u8, sig1, '\n');
    _ = lines1.next(); // skip untrusted comment
    const sig1_line = lines1.next().?;

    var lines2 = mem.splitScalar(u8, sig2, '\n');
    _ = lines2.next(); // skip untrusted comment
    const sig2_line = lines2.next().?;

    // The main signature should be identical
    try testing.expectEqualSlices(u8, sig1_line, sig2_line);
}

test "cr:minisign:09 Minisign: Invalid signature format fails gracefully" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();
    try store.generateKey();

    var pubkey: [32]u8 = undefined;
    try store.deriveEd25519();
    @memcpy(&pubkey, store.ed25519_public);
    store.zeroEd25519();

    // Create hashes
    const test_data = "test data";

    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    // Try various invalid formats
    const invalid_sigs = [_][]const u8{
        "not a signature",
        "untrusted comment: test\nno RU line",
        "RU", // too short
        "RUinvalidbase64!@#$",
        "", // empty
        "untrusted comment: test\nRUvalidbase64\ntrusted comment: test\nbut no trusted signature",
    };

    for (invalid_sigs) |invalid_sig| {
        const result = minisign.verify(&pubkey, &hash, &sha256_hash, invalid_sig, allocator);
        try testing.expect(std.meta.isError(result));
    }
}

test "cr:minisign:10 Minisign: End-to-end with real file hash" {
    const allocator = testing.allocator;

    // Simulate hashing a file
    const file_content = "This is the content of a file we want to sign\nIt has multiple lines\nAnd some data\n";

    // Hash with both algorithms
    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(file_content);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(file_content);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    // Create key
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();
    try store.generateKey();

    // Sign
    const signature = try minisign.sign(&store, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(signature);

    // Export public key
    const pubkey_str = try minisign.getPublicKey(&store, allocator);
    defer allocator.free(pubkey_str);

    // Extract raw public key for verification
    var pubkey: [32]u8 = undefined;
    try store.deriveEd25519();
    @memcpy(&pubkey, store.ed25519_public);
    store.zeroEd25519();

    // Verify
    const trusted_comment = try minisign.verify(&pubkey, &hash, &sha256_hash, signature, allocator);
    defer allocator.free(trusted_comment);

    // Verify trusted comment contains expected data
    try testing.expect(mem.indexOf(u8, trusted_comment, "testfile.txt") != null);
    try testing.expect(mem.indexOf(u8, trusted_comment, "Test Tag") != null);

    // Simulate changed file - should fail
    const changed_content = "This is DIFFERENT content";

    var hasher_blake2 = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake2.update(changed_content);
    var hash2: [64]u8 = undefined;
    hasher_blake2.final(&hash2);

    var hasher_sha2 = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha2.update(changed_content);
    var sha256_hash2: [32]u8 = undefined;
    hasher_sha2.final(&sha256_hash2);

    const result = minisign.verify(&pubkey, &hash2, &sha256_hash2, signature, allocator);
    try testing.expectError(error.SignatureVerificationFailed, result);
}

test "cr:minisign:11 Minisign: Valid Ed25519 signature but invalid BIP-340 signature" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();
    try store.generateKey();

    // Create hashes for original data
    const test_data = "test data";

    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    // Sign with correct hashes
    const signature = try minisign.sign(&store, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(signature);

    // Get public key
    var pubkey: [32]u8 = undefined;
    try store.deriveEd25519();
    @memcpy(&pubkey, store.ed25519_public);
    store.zeroEd25519();

    // Create a different SHA-256 hash (simulating tampered data for BIP-340)
    const different_data = "different data";
    var hasher_sha2 = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha2.update(different_data);
    var wrong_sha256_hash: [32]u8 = undefined;
    hasher_sha2.final(&wrong_sha256_hash);

    // Verify with correct Blake2b hash but wrong SHA-256 hash
    // The Ed25519 signature will verify, but BIP-340 should fail
    const result = minisign.verify(&pubkey, &hash, &wrong_sha256_hash, signature, allocator);
    try testing.expectError(error.NostrSignatureVerificationFailed, result);
}

test "cr:minisign:12 Minisign: Both Ed25519 and BIP-340 must verify for success" {
    const allocator = testing.allocator;
    var secure_input = try SecureInput.init(allocator);
    defer secure_input.deinit();
    var store = try KeyStore.init(&secure_input, allocator);
    defer store.deinit();
    try store.generateKey();

    // Create hashes for original data
    const test_data = "test data";

    var hasher_blake = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake.update(test_data);
    var hash: [64]u8 = undefined;
    hasher_blake.final(&hash);

    var hasher_sha = crypto.hash.sha2.Sha256.init(.{});
    hasher_sha.update(test_data);
    var sha256_hash: [32]u8 = undefined;
    hasher_sha.final(&sha256_hash);

    // Sign with correct hashes
    const signature = try minisign.sign(&store, &hash, &sha256_hash, "testfile.txt", "Test Tag", allocator);
    defer allocator.free(signature);

    // Get public key
    var pubkey: [32]u8 = undefined;
    try store.deriveEd25519();
    @memcpy(&pubkey, store.ed25519_public);
    store.zeroEd25519();

    // Verify with both correct hashes - should succeed
    const trusted_comment = try minisign.verify(&pubkey, &hash, &sha256_hash, signature, allocator);
    defer allocator.free(trusted_comment);

    try testing.expect(mem.indexOf(u8, trusted_comment, "testfile.txt") != null);
    try testing.expect(mem.indexOf(u8, trusted_comment, "nostr_sig:") != null);
    try testing.expect(mem.indexOf(u8, trusted_comment, "npub:") != null);

    // Now verify with wrong Blake2b hash - Ed25519 should fail first
    var hasher_blake2 = crypto.hash.blake2.Blake2b512.init(.{});
    hasher_blake2.update("different data");
    var wrong_hash: [64]u8 = undefined;
    hasher_blake2.final(&wrong_hash);

    const result = minisign.verify(&pubkey, &wrong_hash, &sha256_hash, signature, allocator);
    try testing.expectError(error.SignatureVerificationFailed, result);
}
