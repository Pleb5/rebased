// agent/client.zig - High-level client API

const std = @import("std");

const Config = @import("config").Config;

const dispatch = @import("agent_dispatch");
const protocol = @import("agent_messages_protocol");
const control = @import("agent_messages_control");
const mgmt = @import("agent_messages_mgmt");
const query = @import("agent_messages_query");
const sign = @import("agent_messages_sign");
const verify = @import("agent_messages_verify");

/// ATTN: LIFETIME CONTRACT
/// Returned slices are valid until the next Client method call.
/// If you need the data across multiple calls, use allocator.dupe().
pub const Client = struct {
    agent: *dispatch.Agent,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, config: *Config) !Client {
        const agent = try allocator.create(dispatch.Agent);
        agent.* = try dispatch.Agent.init(allocator, config);

        return .{
            .agent = agent,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *Client) void {
        self.agent.deinit();
        self.allocator.destroy(self.agent);
    }

    pub fn updateTty(self: *Client, tty_path: []const u8) !void {
        self.agent.workspace.clear();

        var request = protocol.TtyUpdateRequest.init(self.agent.workspace.send);
        try request.setTtyPath(tty_path, self.agent.workspace.send);

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn loadKey(self: *Client, name: []const u8) !void {
        self.agent.workspace.clear();

        var request = control.LoadKeyRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn unloadKey(self: *Client, name: []const u8) !void {
        self.agent.workspace.clear();

        var request = control.UnloadKeyRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn unloadAll(self: *Client) !void {
        self.agent.workspace.clear();

        var request = control.UnloadAllRequest.init(self.agent.workspace.send);
        request.set();

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn listKeys(self: *Client) !control.ListKeysResponse {
        self.agent.workspace.clear();

        var request = control.ListKeysRequest.init(self.agent.workspace.send);
        request.set();

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return msg.list_keys_response;
    }

    pub fn generateKey(self: *Client, name: []const u8) !void {
        self.agent.workspace.clear();

        var request = mgmt.GenerateKeyRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn deleteKey(self: *Client, name: []const u8) !void {
        self.agent.workspace.clear();

        var request = mgmt.DeleteKeyRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn setEmail(self: *Client, name: []const u8, email_: []const u8) !void {
        self.agent.workspace.clear();

        var request = mgmt.SetEmailRequest.init(self.agent.workspace.send);
        try request.setNameAndEmail(name, email_, self.agent.workspace.send);

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn addKey(self: *Client, name: []const u8) !void {
        self.agent.workspace.clear();

        var request = mgmt.AddKeyRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn npub(self: *Client, name: []const u8) ![]const u8 {
        self.agent.workspace.clear();

        var request = query.NpubRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return msg.npub_response.string;
    }

    pub fn sshPubkey(self: *Client, name: []const u8) ![]const u8 {
        self.agent.workspace.clear();

        var request = query.SshPubkeyRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return msg.ssh_pubkey_response.string;
    }

    pub fn email(self: *Client, name: []const u8) ![]const u8 {
        self.agent.workspace.clear();

        var request = query.EmailRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return msg.email_response.string;
    }

    pub fn minisignPubkey(self: *Client, name: []const u8) ![]const u8 {
        self.agent.workspace.clear();

        var request = query.MinisignPubkeyRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return msg.minisign_pubkey_response.string;
    }

    pub fn nsec(self: *Client, name: []const u8) !void {
        self.agent.workspace.clear();

        var request = query.NsecRequest.init(self.agent.workspace.send);
        try request.setName(name, self.agent.workspace.send);

        _ = try self.agent.sendAndRecv(request.asBytes());
    }

    pub fn nostrSign(self: *Client, name: []const u8, hash: *const [32]u8) !*const [64]u8 {
        self.agent.workspace.clear();

        var request = sign.NostrSignRequest.init(self.agent.workspace.send);
        try request.setNameAndHash(name, hash, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return @ptrCast(msg.nostr_sign_response.signature[0..64]);
    }

    pub fn sshSign(self: *Client, name: []const u8, payload: []const u8, namespace: []const u8) ![]const u8 {
        self.agent.workspace.clear();

        var request = sign.SshSignRequest.init(self.agent.workspace.send);
        try request.setFields(name, payload, namespace, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return msg.ssh_sign_response.signature;
    }

    pub fn minisignSign(
        self: *Client,
        name: []const u8,
        blake2b: *const [64]u8,
        sha256: *const [32]u8,
        filename: []const u8,
        tag: []const u8,
    ) ![]const u8 {
        self.agent.workspace.clear();

        var request = sign.MinisignSignRequest.init(self.agent.workspace.send);
        try request.setFields(name, blake2b, sha256, filename, tag, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return msg.minisign_sign_response.signature;
    }

    pub fn bip340Verify(self: *Client, pubkey: *const [32]u8, msg_hash: *const [32]u8, signature: *const [64]u8) !bool {
        self.agent.workspace.clear();

        var request = verify.Bip340VerifyRequest.init(self.agent.workspace.send);
        try request.setFields(pubkey, msg_hash, signature, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return msg.bip340_verify_response.valid[0] != 0;
    }

    pub fn minisignVerify(
        self: *Client,
        pubkey: *const [32]u8,
        blake2b: *const [64]u8,
        sha256: *const [32]u8,
        signature: []const u8,
    ) !struct { valid: bool, comment: []const u8 } {
        self.agent.workspace.clear();

        var request = verify.MinisignVerifyRequest.init(self.agent.workspace.send);
        try request.setFields(pubkey, blake2b, sha256, signature, self.agent.workspace.send);

        const msg = try self.agent.sendAndRecv(request.asBytes());
        return .{
            .valid = msg.minisign_verify_response.valid[0] != 0,
            .comment = msg.minisign_verify_response.comment,
        };
    }
};
