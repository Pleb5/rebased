const std = @import("std");
const hash = std.hash.CityHash32.hash;
const builtin = @import("builtin");

const info = @import("info");
const io = @import("io");
const Config = @import("config").Config;
const ArgParser = @import("args").ArgParser;

const printError = @import("cli_errors").printError;
const CliError = @import("cli_errors").CliError;
const keys = @import("cli_commands_keys");
const repo = @import("cli_commands_repo");
const broadcast = @import("cli_commands_broadcast");
const minisign = @import("cli_commands_minisign");
const utils = @import("cli_commands_utils");
const release = @import("cli_commands_release");

pub fn safeDispatch(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) u8 {
    const result = dispatch(allocator, parser, config) catch |err| {
        printError(err, "");
        return 1;
    };

    return result;
}

fn notFound(
    _: std.mem.Allocator,
    _: *const ArgParser,
    _: *Config,
) CliError!u8 {
    try io.eprint("Unknown command\n", .{});
    try io.eprint("Use -h for usage information.\n", .{});
    return 1;
}

pub fn dispatch(
    allocator: std.mem.Allocator,
    parser: *const ArgParser,
    config: *Config,
) !u8 {
    const command = parser.positional(0) orelse "none";
    if (std.mem.eql(u8, command, "config-shell")) {
        return cmdConfigShell();
    }
    if (std.mem.eql(u8, command, "plist")) {
        return cmdMacOsPlist(config);
    }
    // Dispatch to command handlers

    const cmdFn = switch (hash(command)) {
        hash("gen") => &keys.cmdGen,
        hash("add") => &keys.cmdAdd,
        hash("del") => &keys.cmdDel,
        hash("switch") => &keys.cmdSwitch,
        hash("whoami") => &keys.cmdWhoami,
        hash("keyname") => &keys.cmdKeyname,
        hash("email") => &keys.cmdEmail,
        hash("npub") => &keys.cmdNpub,
        hash("nsec") => &keys.cmdNsec,
        hash("sshpub") => &keys.cmdSshpub,
        hash("lock") => &keys.cmdLock,
        hash("init") => &repo.cmdInit,
        hash("publish") => &repo.cmdPublish,
        hash("release") => &release.cmdRelease,
        hash("announce") => &broadcast.cmdAnnounce,
        hash("alert") => &broadcast.cmdAlert,
        hash("rfc") => &broadcast.cmdRfc,
        hash("broadcast") => &broadcast.cmdBroadcast,
        hash("profile") => &broadcast.cmdProfile,
        hash("blossom") => &broadcast.cmdBlossom,
        hash("minisign-pubkey") => &minisign.cmdMinisignPubkey,
        hash("minisign-sign") => &minisign.cmdMinisignSign,
        hash("minisign-verify") => &minisign.cmdMinisignVerify,
        hash("nip05") => &utils.cmdNip05,
        hash("gittr") => &utils.cmdGittr,
        else => &notFound,
    };
    return cmdFn(allocator, parser, config);
}

/// Output shell integration code
fn cmdConfigShell() u8 {
    if (builtin.os.tag == .macos) {
        return cmdConfigShellMacOS();
    } else {
        return cmdConfigShellLinux();
    }
}

fn cmdConfigShellLinux() u8 {
    io.print(
        \\# ----------- BEGIN BASED CONFIG -----------
        \\gowoke() {{
        \\    if [ -n "$SSH_AUTH_SOCK_ORIG" ] && [ -S "$SSH_AUTH_SOCK_ORIG" ]; then
        \\        export SSH_AUTH_SOCK="$SSH_AUTH_SOCK_ORIG"
        \\    fi
        \\    unset SSH_AUTH_SOCK_ORIG
        \\    unset -f git ssh scp sftp rsync 2>/dev/null
        \\    unset BASED_ACTIVE BASED_SHELL_SETUP
        \\}}
        \\update_based_agent() {{
        \\    git-based agent tty-update "$(tty)" 2>/dev/null
        \\}}
        \\bebased() {{
        \\    git() {{
        \\        local cmd="${{1:-}}"  # safer default
        \\        if [[ "$cmd" == "based" ]]; then
        \\            command git-based "${{@:2}}"
        \\            local cmd_status=$?
        \\            if [[ $cmd_status -eq 0 && ( "${{2:-}}" == "gen" \
        \\                     || "${{2:-}}" == "add" \
        \\                     || "${{2:-}}" == "switch" ) ]]; then
        \\                if [[ -n $3 ]]; then
        \\                  export BASED_ACTIVE="$3"
        \\                  echo "👤 Active key set to: $BASED_ACTIVE"
        \\                fi
        \\            fi
        \\            update_based_agent
        \\            return $cmd_status
        \\        else
        \\            update_based_agent
        \\            command git "$@"
        \\            return $?
        \\        fi
        \\    }}
        \\    for cmd in ssh scp sftp rsync; do
        \\        eval "$cmd() {{ update_based_agent; command $cmd \"\$@\"; }}"
        \\    done
        \\    : "${{SSH_AUTH_SOCK_ORIG:=$SSH_AUTH_SOCK}}"
        \\    eval "$(git-based agent)"  # Initial env setup from agent    
        \\    export BASED_SHELL_SETUP="TRUE"
        \\    update_based_agent
        \\}}
        \\# ------------ END BASED CONFIG ------------
        \\
    , .{}) catch {};
    return 0;
}

fn cmdConfigShellMacOS() u8 {
    io.print(
        \\# ----------- BEGIN BASED CONFIG -----------
        \\gowoke() {{
        \\    if [ -n "$SSH_AUTH_SOCK_ORIG" ] && [ -S "$SSH_AUTH_SOCK_ORIG" ]; then
        \\        export SSH_AUTH_SOCK="$SSH_AUTH_SOCK_ORIG"
        \\    fi
        \\    unset SSH_AUTH_SOCK_ORIG
        \\    unset -f git ssh scp sftp rsync 2>/dev/null
        \\    unset BASED_ACTIVE BASED_SHELL_SETUP
        \\}}
        \\update_based_agent() {{
        \\    git-based agent tty-update "$(tty)" 2>/dev/null
        \\}}
        \\bebased() {{
        \\    local plist_dir="$HOME/.based"
        \\    local label="net.zsubmesh.rebased.agent"
        \\    local plist_file="$plist_dir/$label.plist"
        \\    if [ ! -f "$plist_file" ]; then
        \\        echo "Generating launchd plist..."
        \\        git-based plist > "$plist_file"
        \\    fi
        \\    if ! launchctl list "$label" >/dev/null 2>&1; then
        \\        echo "Starting git-based agent via launchd..."
        \\        launchctl load "$plist_file"
        \\        local sock_path="$HOME/.based/agent.sock"
        \\        local i=0
        \\        while [ $i -lt 50 ] && [ ! -S "$sock_path" ]; do
        \\            sleep 0.1
        \\            i=$((i + 1))
        \\        done
        \\        if [ ! -S "$sock_path" ]; then
        \\            echo "Warning: Agent socket not ready after 5 seconds"
        \\            echo "Check logs: tail -f $HOME/.based/agent.log"
        \\        fi
        \\    fi
        \\    git() {{
        \\        local cmd="${{1:-}}"  # safer default
        \\        if [[ "$cmd" == "based" ]]; then
        \\            command git-based "${{@:2}}"
        \\            local cmd_status=$?
        \\            if [[ $cmd_status -eq 0 && ( "${{2:-}}" == "gen" \
        \\                     || "${{2:-}}" == "add" \
        \\                     || "${{2:-}}" == "switch" ) ]]; then
        \\                if [[ -n $3 ]]; then
        \\                  export BASED_ACTIVE="$3"
        \\                  echo "👤 Active key set to: $BASED_ACTIVE"
        \\                fi
        \\            fi
        \\            update_based_agent
        \\            return $cmd_status
        \\        else
        \\            update_based_agent
        \\            command git "$@"
        \\            return $?
        \\        fi
        \\    }}
        \\    for cmd in ssh scp sftp rsync; do
        \\        eval "$cmd() {{ update_based_agent; command $cmd \"\$@\"; }}"
        \\    done
        \\    : "${{SSH_AUTH_SOCK_ORIG:=$SSH_AUTH_SOCK}}"
        \\    eval "$(git-based agent)"  # Initial env setup from agent    
        \\    export BASED_SHELL_SETUP="TRUE"
        \\    update_based_agent
        \\}}
        \\# ------------ END BASED CONFIG ------------
        \\
    , .{}) catch {};
    return 0;
}

// Output the plist for macos
fn cmdMacOsPlist(config: *Config) u8 {
    const self_path = config.getSelfPath() catch {
        return 1;
    };
    defer config.allocator.free(self_path);
    io.print(
        \\<?xml version="1.0" encoding="UTF-8"?>
        \\<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
        \\         "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        \\<plist version="1.0">
        \\<dict>
        \\    <key>Label</key>
        \\    <string>net.zsubmesh.rebased.agent</string>
        \\    <key>ProgramArguments</key>
        \\    <array>
        \\        <string>{s}</string>
        \\        <string>agent</string>
        \\        <string>--foreground</string>
        \\    </array>
        \\    <key>RunAtLoad</key>
        \\    <false/>
        \\    <key>KeepAlive</key>
        \\    <true/>
        \\    <key>StandardOutPath</key>
        \\    <string>{s}/agent.log</string>
        \\    <key>StandardErrorPath</key>
        \\    <string>{s}/agent.log</string>
        \\</dict>
        \\</plist>
    , .{ self_path, config.based_dir, config.based_dir }) catch {};
    return 0;
}
