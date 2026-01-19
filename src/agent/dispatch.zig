// agent/dispatch.zig - High-level Agent interface and message routing

const std = @import("std");
const mem = std.mem;
const net = std.net;

const Config = @import("config").Config;

const util = @import("agent_util");
const protocol = @import("agent_messages_protocol");
const ssh = @import("agent_messages_ssh");
const control = @import("agent_messages_control");
const mgmt = @import("agent_messages_mgmt");
const query = @import("agent_messages_query");
const sign = @import("agent_messages_sign");
const verify = @import("agent_messages_verify");

const KeyCache = util.KeyCache;

const ProtocolWorkspace = util.ProtocolWorkspace;

// ============================================================================
// Message Union - All protocol messages
// ============================================================================

pub const Message = union(enum) {
    success: protocol.SuccessResponse,
    error_response: protocol.ErrorResponse,
    tty_update: protocol.TtyUpdateRequest,
    ssh_failure: ssh.FailureResponse,
    ssh_request_identities: ssh.RequestIdentities,
    ssh_identities_answer: ssh.IdentitiesAnswer,
    ssh_auth_request: ssh.AuthRequest,
    ssh_auth_response: ssh.AuthResponse,
    load_key: control.LoadKeyRequest,
    unload_key: control.UnloadKeyRequest,
    unload_all: control.UnloadAllRequest,
    list_keys: control.ListKeysRequest,
    list_keys_response: control.ListKeysResponse,
    generate_key: mgmt.GenerateKeyRequest,
    set_email: mgmt.SetEmailRequest,
    add_key: mgmt.AddKeyRequest,
    delete_key: mgmt.DeleteKeyRequest,
    npub_request: query.NpubRequest,
    npub_response: query.NpubResponse,
    ssh_pubkey_request: query.SshPubkeyRequest,
    ssh_pubkey_response: query.SshPubkeyResponse,
    email_request: query.EmailRequest,
    email_response: query.EmailResponse,
    minisign_pubkey_request: query.MinisignPubkeyRequest,
    minisign_pubkey_response: query.MinisignPubkeyResponse,
    nsec_request: query.NsecRequest,
    nostr_sign_request: sign.NostrSignRequest,
    nostr_sign_response: sign.NostrSignResponse,
    ssh_sign_request: sign.SshSignRequest,
    ssh_sign_response: sign.SshSignResponse,
    minisign_sign_request: sign.MinisignSignRequest,
    minisign_sign_response: sign.MinisignSignResponse,
    bip340_verify_request: verify.Bip340VerifyRequest,
    bip340_verify_response: verify.Bip340VerifyResponse,
    minisign_verify_request: verify.MinisignVerifyRequest,
    minisign_verify_response: verify.MinisignVerifyResponse,

    pub fn from(workspace: []u8) !Message {
        if (workspace.len < 5) return error.BufferTooSmall;

        const msg_type = workspace[4];
        return switch (msg_type) {
            protocol.SSH_AGENT_SUCCESS => blk: {
                var msg = protocol.SuccessResponse.init(workspace);
                try msg.validate();
                break :blk .{ .success = msg };
            },
            protocol.SSH_AGENT_ERROR => blk: {
                var msg = protocol.ErrorResponse.init(workspace);
                try msg.validate();
                break :blk .{ .error_response = msg };
            },
            protocol.BASED_AGENT_TTY_UPDATE => blk: {
                var msg = protocol.TtyUpdateRequest.init(workspace);
                try msg.validate();
                break :blk .{ .tty_update = msg };
            },
            ssh.SSH_AGENT_FAILURE => blk: {
                var msg = ssh.FailureResponse.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_failure = msg };
            },
            ssh.SSH_AGENT_REQUEST_IDENTITIES => blk: {
                var msg = ssh.RequestIdentities.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_request_identities = msg };
            },
            ssh.SSH_AGENT_IDENTITIES_ANSWER => blk: {
                var msg = ssh.IdentitiesAnswer.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_identities_answer = msg };
            },
            ssh.SSH_AGENT_AUTH_REQUEST => blk: {
                var msg = ssh.AuthRequest.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_auth_request = msg };
            },
            ssh.SSH_AGENT_AUTH_RESPONSE => blk: {
                var msg = ssh.AuthResponse.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_auth_response = msg };
            },
            control.BASED_AGENT_LOAD_KEY => blk: {
                var msg = control.LoadKeyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .load_key = msg };
            },
            control.BASED_AGENT_UNLOAD_KEY => blk: {
                var msg = control.UnloadKeyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .unload_key = msg };
            },
            control.BASED_AGENT_UNLOAD_ALL => blk: {
                var msg = control.UnloadAllRequest.init(workspace);
                try msg.validate();
                break :blk .{ .unload_all = msg };
            },
            control.BASED_AGENT_LIST_KEYS_REQUEST => blk: {
                var msg = control.ListKeysRequest.init(workspace);
                try msg.validate();
                break :blk .{ .list_keys = msg };
            },
            control.BASED_AGENT_LIST_KEYS_RESPONSE => blk: {
                var msg = control.ListKeysResponse.init(workspace);
                try msg.validate();
                break :blk .{ .list_keys_response = msg };
            },
            mgmt.BASED_AGENT_GENERATE_KEY => blk: {
                var msg = mgmt.GenerateKeyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .generate_key = msg };
            },
            mgmt.BASED_AGENT_DELETE_KEY => blk: {
                var msg = mgmt.DeleteKeyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .delete_key = msg };
            },
            mgmt.BASED_AGENT_SET_EMAIL => blk: {
                var msg = mgmt.SetEmailRequest.init(workspace);
                try msg.validate();
                break :blk .{ .set_email = msg };
            },
            mgmt.BASED_AGENT_ADD_KEY => blk: {
                var msg = mgmt.AddKeyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .add_key = msg };
            },
            query.BASED_AGENT_NPUB_REQUEST => blk: {
                var msg = query.NpubRequest.init(workspace);
                try msg.validate();
                break :blk .{ .npub_request = msg };
            },
            query.BASED_AGENT_NPUB_RESPONSE => blk: {
                var msg = query.NpubResponse.init(workspace);
                try msg.validate();
                break :blk .{ .npub_response = msg };
            },
            query.BASED_AGENT_SSH_PUBKEY_REQUEST => blk: {
                var msg = query.SshPubkeyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_pubkey_request = msg };
            },
            query.BASED_AGENT_SSH_PUBKEY_RESPONSE => blk: {
                var msg = query.SshPubkeyResponse.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_pubkey_response = msg };
            },
            query.BASED_AGENT_EMAIL_REQUEST => blk: {
                var msg = query.EmailRequest.init(workspace);
                try msg.validate();
                break :blk .{ .email_request = msg };
            },
            query.BASED_AGENT_EMAIL_RESPONSE => blk: {
                var msg = query.EmailResponse.init(workspace);
                try msg.validate();
                break :blk .{ .email_response = msg };
            },
            query.BASED_AGENT_MINISIGN_PUBKEY_REQUEST => blk: {
                var msg = query.MinisignPubkeyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .minisign_pubkey_request = msg };
            },
            query.BASED_AGENT_MINISIGN_PUBKEY_RESPONSE => blk: {
                var msg = query.MinisignPubkeyResponse.init(workspace);
                try msg.validate();
                break :blk .{ .minisign_pubkey_response = msg };
            },
            query.BASED_AGENT_NSEC_REQUEST => blk: {
                var msg = query.NsecRequest.init(workspace);
                try msg.validate();
                break :blk .{ .nsec_request = msg };
            },
            sign.BASED_AGENT_NOSTR_SIGN_REQUEST => blk: {
                var msg = sign.NostrSignRequest.init(workspace);
                try msg.validate();
                break :blk .{ .nostr_sign_request = msg };
            },
            sign.BASED_AGENT_NOSTR_SIGN_RESPONSE => blk: {
                var msg = sign.NostrSignResponse.init(workspace);
                try msg.validate();
                break :blk .{ .nostr_sign_response = msg };
            },
            sign.BASED_AGENT_SSH_SIGN_REQUEST => blk: {
                var msg = sign.SshSignRequest.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_sign_request = msg };
            },
            sign.BASED_AGENT_SSH_SIGN_RESPONSE => blk: {
                var msg = sign.SshSignResponse.init(workspace);
                try msg.validate();
                break :blk .{ .ssh_sign_response = msg };
            },
            sign.BASED_AGENT_MINISIGN_SIGN_REQUEST => blk: {
                var msg = sign.MinisignSignRequest.init(workspace);
                try msg.validate();
                break :blk .{ .minisign_sign_request = msg };
            },
            sign.BASED_AGENT_MINISIGN_SIGN_RESPONSE => blk: {
                var msg = sign.MinisignSignResponse.init(workspace);
                try msg.validate();
                break :blk .{ .minisign_sign_response = msg };
            },
            verify.BASED_AGENT_BIP340_VERIFY_REQUEST => blk: {
                var msg = verify.Bip340VerifyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .bip340_verify_request = msg };
            },
            verify.BASED_AGENT_BIP340_VERIFY_RESPONSE => blk: {
                var msg = verify.Bip340VerifyResponse.init(workspace);
                try msg.validate();
                break :blk .{ .bip340_verify_response = msg };
            },
            verify.BASED_AGENT_MINISIGN_VERIFY_REQUEST => blk: {
                var msg = verify.MinisignVerifyRequest.init(workspace);
                try msg.validate();
                break :blk .{ .minisign_verify_request = msg };
            },
            verify.BASED_AGENT_MINISIGN_VERIFY_RESPONSE => blk: {
                var msg = verify.MinisignVerifyResponse.init(workspace);
                try msg.validate();
                break :blk .{ .minisign_verify_response = msg };
            },
            else => error.UnknownMessageType,
        };
    }
};

// ============================================================================
// Agent - Unified client/server interface
// ============================================================================

pub const Agent = struct {
    allocator: mem.Allocator,
    config: *Config,
    workspace: *ProtocolWorkspace,
    cache: ?*KeyCache = null,
    direct_agent: ?*Agent = null,

    pub fn init(allocator: mem.Allocator, config: *Config) !Agent {
        const workspace = try ProtocolWorkspace.init(allocator);
        return .{
            .allocator = allocator,
            .config = config,
            .workspace = workspace,
        };
    }

    pub fn initKeyCache(self: *Agent) !void {
        if (self.cache != null) return error.AlreadyInitialized;
        const cache = try self.allocator.create(KeyCache);
        cache.* = try KeyCache.init(self.allocator, self.config);
        self.cache = cache;
    }

    pub fn deinit(self: *Agent) void {
        self.workspace.deinit(self.allocator);
        if (self.cache) |cache| {
            cache.deinit();
            self.allocator.destroy(cache); // ← Don't forget to free it!
        }
    }

    pub fn sendAndRecv(self: *Agent, request_bytes: []const u8) !Message {
        const response_bytes = if (self.direct_agent) |server_agent| blk: {
            const server_response = server_agent.handleMessage(request_bytes) catch |err|
                try server_agent.handleError(err);

            // Copy to client's recv buffer (like socket mode does)
            if (server_response.len > self.workspace.recv.len) return error.BufferTooSmall;
            @memcpy(self.workspace.recv[0..server_response.len], server_response);
            break :blk self.workspace.recv[0..server_response.len];
        } else blk: {
            const socket_path = try self.config.socketPath();
            defer self.config.allocator.free(socket_path);
            const stream = try util.connect(socket_path);
            defer stream.close();
            try util.send(stream, request_bytes);
            break :blk try util.recv(stream, self.workspace.recv);
        };
        const msg = try Message.from(@constCast(response_bytes));
        if (msg == .error_response) {
            std.log.warn(
                "Agent returned error: code={s}, message={s}\n",
                .{ msg.error_response.error_code, msg.error_response.message },
            );
            return msg.error_response.toZigError();
        }
        if (msg == .ssh_failure) {
            return error.OperationFailed;
        }
        return msg;
    }

    pub fn handleMessage(self: *Agent, msg_bytes: []const u8) ![]const u8 {
        const cache = self.cache orelse return error.NoKeyCache;
        const msg = try Message.from(@constCast(msg_bytes));

        return switch (msg) {
            .tty_update => |req| try req.handle(cache, self.workspace.send),
            .ssh_request_identities => |req| try req.handle(cache, self.workspace.send),
            .ssh_auth_request => |req| try req.handle(cache, self.workspace.send),
            .load_key => |req| try req.handle(cache, self.workspace.send),
            .unload_key => |req| try req.handle(cache, self.workspace.send),
            .unload_all => |req| try req.handle(cache, self.workspace.send),
            .list_keys => |req| try req.handle(cache, self.workspace.send),
            .generate_key => |req| try req.handle(cache, self.workspace.send),
            .set_email => |req| try req.handle(cache, self.workspace.send),
            .add_key => |req| try req.handle(cache, self.workspace.send),
            .delete_key => |req| try req.handle(cache, self.workspace.send),
            .npub_request => |req| try req.handle(cache, self.workspace.send),
            .ssh_pubkey_request => |req| try req.handle(cache, self.workspace.send),
            .email_request => |req| try req.handle(cache, self.workspace.send),
            .minisign_pubkey_request => |req| try req.handle(cache, self.workspace.send),
            .nsec_request => |req| try req.handle(cache, self.workspace.send),
            .nostr_sign_request => |req| try req.handle(cache, self.workspace.send),
            .ssh_sign_request => |req| try req.handle(cache, self.workspace.send),
            .minisign_sign_request => |req| try req.handle(cache, self.workspace.send),
            .bip340_verify_request => |req| try req.handle(cache, self.workspace.send),
            .minisign_verify_request => |req| try req.handle(cache, self.workspace.send),

            // Response messages shouldn't be received by server
            .success,
            .error_response,
            .ssh_failure,
            .ssh_identities_answer,
            .ssh_auth_response,
            .list_keys_response,
            .npub_response,
            .ssh_pubkey_response,
            .email_response,
            .minisign_pubkey_response,
            .nostr_sign_response,
            .ssh_sign_response,
            .minisign_sign_response,
            .bip340_verify_response,
            .minisign_verify_response,
            => error.UnexpectedMessage,
        };
    }

    pub fn handleError(self: *Agent, err: anyerror) ![]const u8 {
        const err_code: util.ErrorCode = switch (err) {
            error.FileNotFound => .file_not_found,
            error.DecryptionFailed => .decryption_failed,
            error.KeyNotFound => .key_not_found,
            error.PinIncorrect => .pin_incorrect,
            error.IoError => .io_error,
            error.PathAlreadyExists => .path_already_exists,
            error.KeyAlreadyExists => .key_already_exists,
            error.SignatureFailed => .signature_failed,
            error.VerificationFailed => .verification_failed,
            error.NoHomeDir => .io_error,
            error.InvalidNsec => .invalid_key_format,
            error.NameInvalid => .name_too_long,
            error.EmailInvalid => .email_too_long,
            error.InvalidBlob => .invalid_field_length,
            else => .unknown_error,
        };
        var err_resp = protocol.ErrorResponse.init(self.workspace.send);
        try err_resp.setError(err_code, @errorName(err), self.workspace.send);
        return err_resp.asBytes();
    }
};
