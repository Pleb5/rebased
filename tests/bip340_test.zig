// Test Suite for BIP340 signing and verification

const std = @import("std");
const testing = std.testing;
const crypto = std.crypto;
const mem = std.mem;
const fs = std.fs;

const based = @import("based");
const bip340 = based.bip340;
const KeyStore = based.KeyStore;
const SecureInput = based.SecureInput;

// ============================================================================
// Test Vectors
// ============================================================================

// BIP-340 Official Test Vectors
// Source: https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv
const Bip340TestVector = struct {
    index: u8,
    secret_key: ?[]const u8, // null for verification-only tests
    public_key: []const u8,
    aux_rand: ?[]const u8, // null for verification-only tests
    message: []const u8,
    signature: []const u8,
    should_verify: bool,
    comment: []const u8,
};

const bip340_test_vectors = [_]Bip340TestVector{
    // Test vector 0: Basic signing
    .{
        .index = 0,
        .secret_key = "0000000000000000000000000000000000000000000000000000000000000003",
        .public_key = "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        .aux_rand = "0000000000000000000000000000000000000000000000000000000000000000",
        .message = "0000000000000000000000000000000000000000000000000000000000000000",
        .signature = "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        .should_verify = true,
        .comment = "test vector 0",
    },
    // Test vector 1
    .{
        .index = 1,
        .secret_key = "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
        .public_key = "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        .aux_rand = "0000000000000000000000000000000000000000000000000000000000000001",
        .message = "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        .signature = "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        .should_verify = true,
        .comment = "test vector 1",
    },
    // Test vector 2
    .{
        .index = 2,
        .secret_key = "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
        .public_key = "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
        .aux_rand = "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
        .message = "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
        .signature = "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
        .should_verify = true,
        .comment = "test vector 2",
    },
    // Test vector 3
    .{
        .index = 3,
        .secret_key = "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
        .public_key = "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
        .aux_rand = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        .message = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        .signature = "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
        .should_verify = true,
        .comment = "test vector 3",
    },
    // Test vector 4: Verification only - public key not on curve
    .{
        .index = 4,
        .secret_key = null,
        .public_key = "EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34",
        .aux_rand = null,
        .message = "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        .signature = "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        .should_verify = false,
        .comment = "public key not on curve",
    },
    // Test vector 5: Verification only - has_even_y(R) is false
    .{
        .index = 5,
        .secret_key = null,
        .public_key = "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        .aux_rand = null,
        .message = "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        .signature = "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
        .should_verify = false,
        .comment = "has_even_y(R) is false",
    },
    // Test vector 6: Verification only - negated message hash
    .{
        .index = 6,
        .secret_key = null,
        .public_key = "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        .aux_rand = null,
        .message = "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        .signature = "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD",
        .should_verify = false,
        .comment = "negated message hash",
    },
};

test "cr:bip340:01 BIP-340 official test vectors" {
    const allocator = testing.allocator;

    for (bip340_test_vectors) |vector| {
        // Parse public key
        var pubkey: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&pubkey, vector.public_key);

        // Parse signature
        var signature: [64]u8 = undefined;
        _ = try std.fmt.hexToBytes(&signature, vector.signature);

        // Parse message
        var message: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&message, vector.message);

        // Test verification
        const is_valid = bip340.verify(&pubkey, &message, &signature);

        if (vector.should_verify) {
            if (!is_valid) {
                std.debug.print("\nFAILED: Test vector {d} should verify but didn't: {s}\n", .{ vector.index, vector.comment });
            }
            try testing.expect(is_valid);
        } else {
            if (is_valid) {
                std.debug.print("\nFAILED: Test vector {d} should NOT verify but did: {s}\n", .{ vector.index, vector.comment });
            }
            try testing.expect(!is_valid);
        }

        // For signing test vectors, also test signing
        if (vector.secret_key) |sk_hex| {
            const test_filename = try std.fmt.allocPrint(allocator, "test_bip340_vec_{d}.dat", .{vector.index});
            defer allocator.free(test_filename);
            defer fs.cwd().deleteFile(test_filename) catch {};
            var secure_input = try SecureInput.init(allocator);
            defer secure_input.deinit();
            var store = try KeyStore.loadWithPin(&secure_input, allocator, test_filename, "testpin");
            defer store.destroy();

            // Set the secret key
            try store.unlock();
            _ = try std.fmt.hexToBytes(store.secp256k1_scalar, sk_hex);
            _ = try store.lock();

            // Note: We can't test deterministic signing with aux_rand since our implementation
            // uses random aux_rand. We verify that our signature validates correctly instead.
            const our_sig = try bip340.sign(store, &message, allocator);
            defer allocator.free(our_sig);

            try testing.expectEqual(@as(usize, 64), our_sig.len);

            const our_sig_array: *const [64]u8 = @ptrCast(our_sig.ptr);
            const our_sig_valid = bip340.verify(&pubkey, &message, our_sig_array);
            try testing.expect(our_sig_valid);
        }
    }
}
