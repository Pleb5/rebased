// src/based.zig
// This file serves as the single public entry point to most of your application's modules.
// Import and re-export only the parts you actually want to be easily accessible from main.zig
// and other high-level code.

const std = @import("std");

pub const info = @import("info");
pub const version = info.VERSION;
pub const githash = info.GIT_HASH;
pub const usage = @import("usage");
pub const ArgParser = @import("args").ArgParser;

pub const log = @import("log");
pub const io = @import("io");

pub const cutil = @import("cutil");

// ── Core / Crypto ───────────────────────────────────────────────────────────────
pub const secure_input = @import("secure_input");
pub const bech32 = @import("bech32");
pub const bip340 = @import("bip340");
pub const ssh = @import("ssh");
pub const minisign = @import("minisign");
pub const keystore = @import("keystore");
pub const helpers = @import("helpers");

// ── Configuration ───────────────────────────────────────────────────────────────
pub const toml = @import("toml");
pub const config = @import("config");

// ── Agent ───────────────────────────────────────────────────────────────────────
pub const agent = struct {
    pub const util = @import("agent_util");
    pub const dispatch = @import("agent_dispatch");
    pub const daemon = @import("agent_daemon");
    pub const client = @import("agent_client");
    pub const messages = struct {
        pub const protocol = @import("agent_messages_protocol");
        pub const control = @import("agent_messages_control");
        pub const mgmt = @import("agent_messages_mgmt");
        pub const query = @import("agent_messages_query");
        pub const sign = @import("agent_messages_sign");
        pub const verify = @import("agent_messages_verify");
        pub const ssh = @import("agent_messages_ssh");
    };
};

// ── Nostr related ───────────────────────────────────────────────────────────────
pub const nostr = struct {
    pub const websocket = @import("nostr_websocket");
    pub const events = @import("nostr_events");
    pub const relay = @import("nostr_relay");
    pub const broadcast = @import("nostr_broadcast");
    pub const blossom = @import("nostr_blossom");
    pub const api = @import("nostr_api");
};

// ── CLI ─────────────────────────────────────────────────────────────────────────
pub const cli = struct {
    pub const errors = @import("cli_errors");
    pub const git = @import("cli_git");
    pub const dispatch = @import("cli_dispatch");

    pub const commands = struct {
        pub const keys = @import("cli_commands_keys");
        pub const repo = @import("cli_commands_repo");
        pub const release = @import("cli_commands_release");
        pub const broadcast = @import("cli_commands_broadcast");
        pub const files = @import("cli_commands_files");
        pub const utils = @import("cli_commands_utils");
    };
};

pub const SecureInput = secure_input.SecureInput;
pub const KeyStore = keystore.KeyStore;
pub const Bech32 = bech32.Bech32;
pub const AgentClient = agent.client.Client;
pub const Config = config.Config;
pub const Usage = usage.Usage;
