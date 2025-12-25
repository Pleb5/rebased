const std = @import("std");
const error_handling = @import("error_handling.zig");

pub const Bech32 = struct {
    const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    fn polymod(values: []const u5) u32 {
        const gen = [5]u32{ 0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3 };
        var chk: u32 = 1;
        for (values) |v| {
            const b = chk >> 25;
            chk = (chk & 0x1ffffff) << 5 ^ @as(u32, v);
            for (0..5) |i| {
                if ((b >> @intCast(i)) & 1 != 0) {
                    chk ^= gen[i];
                }
            }
        }
        return chk;
    }

    fn hrpExpand(hrp: []const u8) [9]u5 {
        var ret: [9]u5 = undefined;
        for (hrp, 0..) |c, i| {
            ret[i] = @intCast(c >> 5);
        }
        ret[hrp.len] = 0;
        for (hrp, 0..) |c, i| {
            ret[hrp.len + 1 + i] = @intCast(c & 31);
        }
        return ret;
    }

    fn createChecksum(hrp: []const u8, data: []const u5) [6]u5 {
        const exp = hrpExpand(hrp);
        var values: [9 + 52 + 6]u5 = undefined;
        @memcpy(values[0..9], &exp);
        @memcpy(values[9 .. 9 + data.len], data);
        @memset(values[9 + data.len ..], 0);

        const pm = polymod(&values) ^ 1;
        var checksum: [6]u5 = undefined;
        for (0..6) |i| {
            checksum[i] = @intCast((pm >> @intCast(5 * (5 - i))) & 31);
        }
        return checksum;
    }

    fn verifyChecksum(hrp: []const u8, data: []const u5) bool {
        const exp = hrpExpand(hrp);
        var values: [9 + 52 + 6]u5 = undefined;
        @memcpy(values[0..9], &exp);
        @memcpy(values[9..], data);
        return polymod(&values) == 1;
    }

    fn charsetDecode(c: u8) ?u5 {
        for (charset, 0..) |ch, i| {
            if (ch == c) return @intCast(i);
        }
        return null;
    }

    pub fn decode(input: []const u8, out_data: []u8) !struct { hrp: []const u8, data: []const u8 } {
        var sep_pos: ?usize = null;
        var i: usize = input.len;
        while (i > 0) {
            i -= 1;
            if (input[i] == '1') {
                sep_pos = i;
                break;
            }
        }

        const sep = sep_pos orelse {
            error_handling.setError("Invalid bech32: no separator found", .{});
            return error.InvalidBech32;
        };

        if (sep < 1 or sep + 7 > input.len) {
            error_handling.setError("Invalid bech32: invalid separator position", .{});
            return error.InvalidBech32;
        }

        const hrp = input[0..sep];
        const data_part = input[sep + 1 ..];

        var data_5bit: [52 + 6]u5 = undefined;
        for (data_part, 0..) |c, idx| {
            const val = charsetDecode(c) orelse {
                error_handling.setError("Invalid bech32: invalid character", .{});
                return error.InvalidBech32;
            };
            data_5bit[idx] = val;
        }

        if (!verifyChecksum(hrp, data_5bit[0..data_part.len])) {
            error_handling.setError("Invalid bech32: checksum failed", .{});
            return error.InvalidBech32;
        }

        const data_5bit_payload = data_5bit[0 .. data_part.len - 6];
        var out_idx: usize = 0;
        var acc: u32 = 0;
        var bits: u32 = 0;

        for (data_5bit_payload) |val| {
            acc = (acc << 5) | val;
            bits += 5;

            while (bits >= 8) {
                bits -= 8;
                if (out_idx >= out_data.len) {
                    error_handling.setError("Invalid bech32: output buffer too small", .{});
                    return error.BufferTooSmall;
                }
                out_data[out_idx] = @intCast((acc >> @intCast(bits)) & 0xFF);
                out_idx += 1;
            }
        }

        if (bits >= 5 or (acc << @intCast(8 - bits)) & 0xFF != 0) {
            error_handling.setError("Invalid bech32: non-zero padding", .{});
            return error.InvalidBech32;
        }

        return .{ .hrp = hrp, .data = out_data[0..out_idx] };
    }

    pub fn encode(hrp: []const u8, data: []const u8, out: []u8) ![]u8 {
        var converted: [52]u5 = undefined;
        var idx: usize = 0;
        var bits: u32 = 0;
        var value: u32 = 0;

        for (data) |b| {
            value = (value << 8) | b;
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                converted[idx] = @intCast((value >> @intCast(bits)) & 31);
                idx += 1;
            }
        }

        if (bits > 0) {
            converted[idx] = @intCast((value << @intCast(5 - bits)) & 31);
            idx += 1;
        }

        const checksum = createChecksum(hrp, converted[0..idx]);

        var pos: usize = 0;
        for (hrp) |c| {
            out[pos] = c;
            pos += 1;
        }
        out[pos] = '1';
        pos += 1;

        for (converted[0..idx]) |v| {
            out[pos] = charset[v];
            pos += 1;
        }
        for (checksum) |v| {
            out[pos] = charset[v];
            pos += 1;
        }

        return out[0..pos];
    }
};
