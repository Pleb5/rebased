// agent/messages/protocol.zig - Universal protocol messages

const std = @import("std");
const mem = std.mem;
const fs = std.fs;
const util = @import("agent_util");
const KeyCache = util.KeyCache;

pub const SSH_AGENT_SUCCESS = util.SSH_AGENT_SUCCESS;
pub const SSH_AGENT_ERROR = util.SSH_AGENT_ERROR;
pub const BASED_AGENT_TTY_UPDATE = util.BASED_AGENT_TTY_UPDATE;

// ============================================================================
// SUCCESS Response (6)
// Wire: [0..4: length=1][4: type=6]
// ============================================================================

pub const SuccessResponse = struct {
    length: []u8,
    msg_type: []u8,

    pub fn init(workspace: []u8) SuccessResponse {
        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
        };
    }

    pub fn set(self: *SuccessResponse) void {
        mem.writeInt(u32, self.length[0..4], 1, .big);
        self.msg_type[0] = SSH_AGENT_SUCCESS;
    }

    pub fn validate(self: *const SuccessResponse) !void {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        if (msg_len != 1) return error.InvalidMessage;
        if (self.msg_type[0] != SSH_AGENT_SUCCESS) return error.WrongMessageType;
    }

    pub fn asBytes(self: *const SuccessResponse) []const u8 {
        return self.length.ptr[0..5];
    }
};

// ============================================================================
// ERROR Response (7)
// Wire: [0..4: length][4: type=7][5..9: error_code][9..13: msg_len][13..: message]
// ============================================================================

pub const ErrorResponse = struct {
    length: []u8,
    msg_type: []u8,
    error_code: []u8,
    msg_len: []u8,
    message: []u8,

    pub fn init(workspace: []u8) ErrorResponse {
        const text_len = if (workspace.len >= 13)
            mem.readInt(u32, workspace[9..13], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .error_code = workspace[5..9],
            .msg_len = workspace[9..13],
            .message = if (text_len > 0 and workspace.len >= 13 + text_len)
                workspace[13 .. 13 + text_len]
            else
                &[_]u8{},
        };
    }

    pub fn setError(self: *ErrorResponse, code: util.ErrorCode, message: []const u8, workspace: []u8) !void {
        if (message.len > 4096) return error.MessageTooLong;
        if (13 + message.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = SSH_AGENT_ERROR;
        mem.writeInt(u32, self.error_code[0..4], @intFromEnum(code), .big);
        mem.writeInt(u32, self.msg_len[0..4], @intCast(message.len), .big);

        @memcpy(workspace[13 .. 13 + message.len], message);
        self.message = workspace[13 .. 13 + message.len];

        const total_msg_len = 1 + 4 + 4 + message.len;
        mem.writeInt(u32, self.length[0..4], @intCast(total_msg_len), .big);
    }

    pub fn validate(self: *const ErrorResponse) !void {
        const msg_len = mem.readInt(u32, self.length[0..4], .big);
        if (msg_len < 9) return error.InvalidMessage;
        if (self.msg_type[0] != SSH_AGENT_ERROR) return error.WrongMessageType;

        const text_len = mem.readInt(u32, self.msg_len[0..4], .big);
        if (text_len > 4096) return error.MessageTooLong;
    }

    pub fn toZigError(self: *const ErrorResponse) error{
        KeyNotFound,
        FileNotFound,
        DecryptionFailed,
        PinIncorrect,
        KeyAlreadyExists,
        PathAlreadyExists,
        KeyAlreadyLoaded,
        NameTooLong,
        EmailTooLong,
        IoError,
        InvalidKeyFormat,
        VerificationFailed,
        ServerError,
    } {
        const code_val = mem.readInt(u32, self.error_code[0..4], .big);
        const code: util.ErrorCode = @enumFromInt(code_val);

        return switch (code) {
            .key_not_found => error.KeyNotFound,
            .file_not_found => error.FileNotFound,
            .decryption_failed => error.DecryptionFailed,
            .pin_incorrect => error.PinIncorrect,
            .key_already_loaded => error.KeyAlreadyLoaded,
            .key_already_exists => error.KeyAlreadyExists,
            .path_already_exists => error.PathAlreadyExists,
            .name_too_long => error.NameTooLong,
            .email_too_long => error.EmailTooLong,
            .io_error => error.IoError,
            .invalid_key_format => error.InvalidKeyFormat,
            .verification_failed => error.VerificationFailed,
            else => error.ServerError,
        };
    }

    pub fn asBytes(self: *const ErrorResponse) []const u8 {
        const total_len = 4 + 1 + 4 + 4 + self.message.len;
        return self.length.ptr[0..total_len];
    }
};

// ============================================================================
// TTY_UPDATE Request (200)
// Wire: [0..4: length][4: type=200][5..9: tty_len][9..: tty_path]
// ============================================================================

pub const TtyUpdateRequest = struct {
    length: []u8,
    msg_type: []u8,
    tty_len: []u8,
    tty_path: []u8,

    pub fn init(workspace: []u8) TtyUpdateRequest {
        const path_len = if (workspace.len >= 9)
            mem.readInt(u32, workspace[5..9], .big)
        else
            0;

        return .{
            .length = workspace[0..4],
            .msg_type = workspace[4..5],
            .tty_len = workspace[5..9],
            .tty_path = if (path_len > 0 and workspace.len >= 9 + path_len)
                workspace[9 .. 9 + path_len]
            else
                &[_]u8{},
        };
    }

    pub fn setTtyPath(self: *TtyUpdateRequest, path: []const u8, workspace: []u8) !void {
        if (path.len == 0 or path.len > util.MAX_FILENAME_LENGTH) return error.InvalidPath;
        if (9 + path.len > workspace.len) return error.BufferTooSmall;

        self.msg_type[0] = BASED_AGENT_TTY_UPDATE;
        mem.writeInt(u32, self.tty_len[0..4], @intCast(path.len), .big);

        @memcpy(workspace[9 .. 9 + path.len], path);
        self.tty_path = workspace[9 .. 9 + path.len];

        const msg_len = 1 + 4 + path.len;
        mem.writeInt(u32, self.length[0..4], @intCast(msg_len), .big);
    }

    pub fn validate(self: *const TtyUpdateRequest) !void {
        if (self.msg_type[0] != BASED_AGENT_TTY_UPDATE) return error.WrongMessageType;
        const path_len = mem.readInt(u32, self.tty_len[0..4], .big);
        if (path_len == 0 or path_len > util.MAX_FILENAME_LENGTH) return error.InvalidPath;
    }

    pub fn asBytes(self: *const TtyUpdateRequest) []const u8 {
        const total_len = 4 + 1 + 4 + self.tty_path.len;
        return self.length.ptr[0..total_len];
    }

    pub fn handle(
        self: *const TtyUpdateRequest,
        cache: *KeyCache,
        workspace: []u8,
    ) ![]const u8 {
        fs.accessAbsolute(self.tty_path, .{}) catch |err| {
            const err_msg = @errorName(err);
            var err_resp = ErrorResponse.init(workspace);
            try err_resp.setError(.io_error, err_msg, workspace);
            return err_resp.asBytes();
        };

        try cache.secure_input.setTty(self.tty_path);

        var success = SuccessResponse.init(workspace);
        success.set();
        return success.asBytes();
    }
};
