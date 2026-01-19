const std = @import("std");

pub fn build(b: *std.Build) void {
    // ────────────────────────────────────────────────────────────────────────
    // Build options: version + platform info (accessible via @import("build_options"))
    // ────────────────────────────────────────────────────────────────────────
    const project_name = "rebased";
    const binary_name = "git-based";
    const target = b.standardTargetOptions(.{});
    const os_tag = target.result.os.tag;
    const cpu_arch = target.result.cpu.arch;
    const triple = b.fmt("{s}-{s}", .{ @tagName(cpu_arch), @tagName(os_tag) });

    const optimize = b.standardOptimizeOption(.{});
    const build_options = b.addOptions();

    const describe_result = b.run(&[_][]const u8{
        "git", "describe", "--tags", "--dirty", "--always", "--abbrev=0",
    });

    const version = std.mem.trimRight(u8, describe_result, " \n\r\t");
    build_options.addOption([]const u8, "version", version);

    // Optional extra: short commit hash
    const git_hash_result = b.run(&[_][]const u8{
        "git", "rev-parse", "--short", "HEAD",
    });
    const git_hash = std.mem.trimRight(u8, git_hash_result, " \n\r\t");
    build_options.addOption([]const u8, "git_hash", git_hash);

    // Other options
    build_options.addOption(std.builtin.OptimizeMode, "optimize_mode", optimize);
    build_options.addOption(bool, "is_debug", optimize == .Debug);
    build_options.addOption(bool, "is_release", optimize != .Debug);
    build_options.addOption(bool, "is_safe", optimize == .ReleaseSafe);

    // Target platform info
    build_options.addOption(std.Target.Os.Tag, "os_tag", os_tag);
    build_options.addOption(std.Target.Cpu.Arch, "cpu_arch", cpu_arch);

    build_options.addOption(bool, "is_windows", os_tag == .windows);
    build_options.addOption(bool, "is_linux", os_tag == .linux);
    build_options.addOption(bool, "is_macos", os_tag == .macos);
    build_options.addOption(bool, "is_freebsd", os_tag == .freebsd);
    build_options.addOption(bool, "is_unix", os_tag != .windows);

    build_options.addOption([]const u8, "target_triple", triple);

    const print_version = b.addWriteFile("version.txt", version);
    const version_step = b.step("version", "Print current version");
    version_step.dependOn(&print_version.step);

    // ────────────────────────────────────────────────────────────────────────
    // Modules
    // ────────────────────────────────────────────────────────────────────────

    const log_mod = b.addModule("log", .{
        .root_source_file = b.path("src/log.zig"),
    });
    const io_mod = b.addModule("io", .{
        .root_source_file = b.path("src/io.zig"),
    });
    const info_mod = b.addModule("info", .{
        .root_source_file = b.path("src/info.zig"),
    });
    info_mod.addOptions("build_options", build_options);
    const usage_mod = b.addModule("usage", .{
        .root_source_file = b.path("src/usage.zig"),
    });
    usage_mod.addImport("info", info_mod);
    const args_mod = b.addModule("args", .{
        .root_source_file = b.path("src/args.zig"),
    });
    const cutil_mod = b.addModule("cutil", .{
        .root_source_file = b.path("src/cutil.zig"),
    });
    const secure_input_mod = b.addModule("secure_input", .{
        .root_source_file = b.path("src/secure_input.zig"),
    });
    const bech32_mod = b.addModule("bech32", .{
        .root_source_file = b.path("src/bech32.zig"),
    });
    const keystore_mod = b.addModule("keystore", .{
        .root_source_file = b.path("src/keystore.zig"),
    });
    keystore_mod.addImport("cutil", cutil_mod);
    keystore_mod.addImport("secure_input", secure_input_mod);
    keystore_mod.addImport("bech32", bech32_mod);
    const bip340_mod = b.addModule("bip340", .{
        .root_source_file = b.path("src/bip340.zig"),
    });
    bip340_mod.addImport("keystore", keystore_mod);
    const ssh_mod = b.addModule("ssh", .{
        .root_source_file = b.path("src/ssh.zig"),
    });
    ssh_mod.addImport("keystore", keystore_mod);
    const helpers_mod = b.addModule("helpers", .{
        .root_source_file = b.path("src/helpers.zig"),
    });
    helpers_mod.addImport("bech32", bech32_mod);
    helpers_mod.addImport("keystore", keystore_mod);
    helpers_mod.addImport("secure_input", secure_input_mod);
    const minisign_mod = b.addModule("minisign", .{
        .root_source_file = b.path("src/minisign.zig"),
    });
    minisign_mod.addImport("keystore", keystore_mod);
    minisign_mod.addImport("bip340", bip340_mod);
    minisign_mod.addImport("bech32", bech32_mod);
    minisign_mod.addImport("helpers", helpers_mod);
    const toml_mod = b.addModule("toml", .{
        .root_source_file = b.path("src/toml.zig"),
    });
    const config_mod = b.addModule("config", .{
        .root_source_file = b.path("src/config.zig"),
    });
    config_mod.addImport("toml", toml_mod);
    const agent_util_mod = b.addModule("agent_util", .{
        .root_source_file = b.path("src/agent/util.zig"),
    });
    agent_util_mod.addImport("config", config_mod);
    agent_util_mod.addImport("secure_input", secure_input_mod);
    agent_util_mod.addImport("keystore", keystore_mod);
    const agent_messages_protocol_mod = b.addModule("agent_messages_protocol", .{
        .root_source_file = b.path("src/agent/messages/protocol.zig"),
    });
    agent_messages_protocol_mod.addImport("agent_util", agent_util_mod);
    const agent_messages_ssh_mod = b.addModule("agent_messages_ssh", .{
        .root_source_file = b.path("src/agent/messages/ssh.zig"),
    });
    agent_messages_ssh_mod.addImport("ssh", ssh_mod);
    agent_messages_ssh_mod.addImport("config", config_mod);
    agent_messages_ssh_mod.addImport("agent_util", agent_util_mod);
    agent_messages_ssh_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    const agent_messages_control_mod = b.addModule("agent_messages_control", .{
        .root_source_file = b.path("src/agent/messages/control.zig"),
    });
    agent_messages_control_mod.addImport("agent_util", agent_util_mod);
    agent_messages_control_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    agent_messages_control_mod.addImport("keystore", keystore_mod);
    const agent_messages_mgmt_mod = b.addModule("agent_messages_mgmt", .{
        .root_source_file = b.path("src/agent/messages/mgmt.zig"),
    });
    agent_messages_mgmt_mod.addImport("agent_util", agent_util_mod);
    agent_messages_mgmt_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    agent_messages_mgmt_mod.addImport("keystore", keystore_mod);
    agent_messages_mgmt_mod.addImport("helpers", helpers_mod);
    const agent_messages_query_mod = b.addModule("agent_messages_query", .{
        .root_source_file = b.path("src/agent/messages/query.zig"),
    });
    agent_messages_query_mod.addImport("agent_util", agent_util_mod);
    agent_messages_query_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    agent_messages_query_mod.addImport("ssh", ssh_mod);
    agent_messages_query_mod.addImport("helpers", helpers_mod);
    agent_messages_query_mod.addImport("minisign", minisign_mod);
    const agent_messages_sign_mod = b.addModule("agent_messages_sign", .{
        .root_source_file = b.path("src/agent/messages/sign.zig"),
    });
    agent_messages_sign_mod.addImport("agent_util", agent_util_mod);
    agent_messages_sign_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    agent_messages_sign_mod.addImport("bip340", bip340_mod);
    agent_messages_sign_mod.addImport("ssh", ssh_mod);
    agent_messages_sign_mod.addImport("minisign", minisign_mod);
    const agent_messages_verify_mod = b.addModule("agent_messages_verify", .{
        .root_source_file = b.path("src/agent/messages/verify.zig"),
    });
    agent_messages_verify_mod.addImport("agent_util", agent_util_mod);
    agent_messages_verify_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    agent_messages_verify_mod.addImport("bip340", bip340_mod);
    agent_messages_verify_mod.addImport("minisign", minisign_mod);
    const agent_dispatch_mod = b.addModule("agent_dispatch", .{
        .root_source_file = b.path("src/agent/dispatch.zig"),
    });
    agent_dispatch_mod.addImport("config", config_mod);
    agent_dispatch_mod.addImport("agent_util", agent_util_mod);
    agent_dispatch_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    agent_dispatch_mod.addImport("agent_messages_ssh", agent_messages_ssh_mod);
    agent_dispatch_mod.addImport("agent_messages_control", agent_messages_control_mod);
    agent_dispatch_mod.addImport("agent_messages_mgmt", agent_messages_mgmt_mod);
    agent_dispatch_mod.addImport("agent_messages_query", agent_messages_query_mod);
    agent_dispatch_mod.addImport("agent_messages_sign", agent_messages_sign_mod);
    agent_dispatch_mod.addImport("agent_messages_verify", agent_messages_verify_mod);
    const agent_client_mod = b.addModule("agent_client", .{
        .root_source_file = b.path("src/agent/client.zig"),
    });
    agent_client_mod.addImport("config", config_mod);
    agent_client_mod.addImport("agent_dispatch", agent_dispatch_mod);
    agent_client_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    agent_client_mod.addImport("agent_messages_control", agent_messages_control_mod);
    agent_client_mod.addImport("agent_messages_mgmt", agent_messages_mgmt_mod);
    agent_client_mod.addImport("agent_messages_query", agent_messages_query_mod);
    agent_client_mod.addImport("agent_messages_sign", agent_messages_sign_mod);
    agent_client_mod.addImport("agent_messages_verify", agent_messages_verify_mod);
    const agent_daemon_mod = b.addModule("agent_daemon", .{
        .root_source_file = b.path("src/agent/daemon.zig"),
    });
    agent_daemon_mod.addImport("cutil", cutil_mod);
    agent_daemon_mod.addImport("config", config_mod);
    agent_daemon_mod.addImport("agent_dispatch", agent_dispatch_mod);
    agent_daemon_mod.addImport("agent_util", agent_util_mod);
    agent_daemon_mod.addImport("agent_client", agent_client_mod);
    const nostr_websocket_mod = b.addModule("nostr_websocket", .{
        .root_source_file = b.path("src/nostr/websocket.zig"),
    });
    const nostr_events_mod = b.addModule("nostr_events", .{
        .root_source_file = b.path("src/nostr/events.zig"),
    });
    nostr_events_mod.addImport("bech32", bech32_mod);
    nostr_events_mod.addImport("agent_client", agent_client_mod);
    const nostr_relay_mod = b.addModule("nostr_relay", .{
        .root_source_file = b.path("src/nostr/relay.zig"),
    });
    nostr_relay_mod.addImport("nostr_websocket", nostr_websocket_mod);
    nostr_relay_mod.addImport("nostr_events", nostr_events_mod);
    const nostr_broadcast_mod = b.addModule("nostr_broadcast", .{
        .root_source_file = b.path("src/nostr/broadcast.zig"),
    });
    nostr_broadcast_mod.addImport("nostr_relay", nostr_relay_mod);
    nostr_broadcast_mod.addImport("nostr_events", nostr_events_mod);
    const nostr_blossom_mod = b.addModule("nostr_blossom", .{
        .root_source_file = b.path("src/nostr/blossom.zig"),
    });
    nostr_blossom_mod.addImport("nostr_events", nostr_events_mod);
    nostr_blossom_mod.addImport("agent_client", agent_client_mod);
    const nostr_api_mod = b.addModule("nostr_api", .{
        .root_source_file = b.path("src/nostr/api.zig"),
    });
    nostr_api_mod.addImport("io", io_mod);
    nostr_api_mod.addImport("config", config_mod);
    nostr_api_mod.addImport("nostr_events", nostr_events_mod);
    nostr_api_mod.addImport("nostr_broadcast", nostr_broadcast_mod);
    nostr_api_mod.addImport("agent_client", agent_client_mod);
    const cli_errors_mod = b.addModule("cli_errors", .{
        .root_source_file = b.path("src/cli/errors.zig"),
    });
    cli_errors_mod.addImport("io", io_mod);
    cli_errors_mod.addImport("agent_client", agent_client_mod);
    const cli_git_mod = b.addModule("cli_git", .{
        .root_source_file = b.path("src/cli/git.zig"),
    });
    cli_git_mod.addImport("io", io_mod);
    cli_git_mod.addImport("args", args_mod);
    cli_git_mod.addImport("cli_errors", cli_errors_mod);
    cli_git_mod.addImport("config", config_mod);
    cli_git_mod.addImport("agent_client", agent_client_mod);
    const cli_commands_keys_mod = b.addModule("cli_commands_keys", .{
        .root_source_file = b.path("src/cli/commands/keys.zig"),
    });
    cli_commands_keys_mod.addImport("io", io_mod);
    cli_commands_keys_mod.addImport("config", config_mod);
    cli_commands_keys_mod.addImport("agent_client", agent_client_mod);
    cli_commands_keys_mod.addImport("cli_errors", cli_errors_mod);
    cli_commands_keys_mod.addImport("cli_git", cli_git_mod);
    cli_commands_keys_mod.addImport("args", args_mod);
    const cli_commands_repo_mod = b.addModule("cli_commands_repo", .{
        .root_source_file = b.path("src/cli/commands/repo.zig"),
    });
    cli_commands_repo_mod.addImport("io", io_mod);
    cli_commands_repo_mod.addImport("config", config_mod);
    cli_commands_repo_mod.addImport("agent_client", agent_client_mod);
    cli_commands_repo_mod.addImport("cli_errors", cli_errors_mod);
    cli_commands_repo_mod.addImport("cli_git", cli_git_mod);
    cli_commands_repo_mod.addImport("args", args_mod);
    cli_commands_repo_mod.addImport("nostr_api", nostr_api_mod);
    const cli_commands_release_mod = b.addModule("cli_commands_release", .{
        .root_source_file = b.path("src/cli/commands/release.zig"),
    });
    cli_commands_release_mod.addImport("io", io_mod);
    cli_commands_release_mod.addImport("config", config_mod);
    cli_commands_release_mod.addImport("args", args_mod);
    cli_commands_release_mod.addImport("bech32", bech32_mod);
    cli_commands_release_mod.addImport("agent_client", agent_client_mod);
    cli_commands_release_mod.addImport("nostr_api", nostr_api_mod);
    cli_commands_release_mod.addImport("cli_errors", cli_errors_mod);
    cli_commands_release_mod.addImport("cli_git", cli_git_mod);
    const cli_commands_broadcast_mod = b.addModule("cli_commands_broadcast", .{
        .root_source_file = b.path("src/cli/commands/broadcast.zig"),
    });
    cli_commands_broadcast_mod.addImport("io", io_mod);
    cli_commands_broadcast_mod.addImport("config", config_mod);
    cli_commands_broadcast_mod.addImport("bech32", bech32_mod);
    cli_commands_broadcast_mod.addImport("args", args_mod);
    cli_commands_broadcast_mod.addImport("agent_client", agent_client_mod);
    cli_commands_broadcast_mod.addImport("nostr_api", nostr_api_mod);
    cli_commands_broadcast_mod.addImport("nostr_blossom", nostr_blossom_mod);
    cli_commands_broadcast_mod.addImport("cli_errors", cli_errors_mod);
    cli_commands_broadcast_mod.addImport("cli_git", cli_git_mod);
    cli_commands_broadcast_mod.addImport("cli_commands_release", cli_commands_release_mod);
    const cli_commands_minisign_mod = b.addModule("cli_commands_minisign", .{
        .root_source_file = b.path("src/cli/commands/minisign.zig"),
    });
    cli_commands_minisign_mod.addImport("io", io_mod);
    cli_commands_minisign_mod.addImport("config", config_mod);
    cli_commands_minisign_mod.addImport("agent_client", agent_client_mod);
    cli_commands_minisign_mod.addImport("cli_errors", cli_errors_mod);
    cli_commands_minisign_mod.addImport("args", args_mod);
    const cli_commands_utils_mod = b.addModule("cli_commands_utils", .{
        .root_source_file = b.path("src/cli/commands/utils.zig"),
    });
    cli_commands_utils_mod.addImport("io", io_mod);
    cli_commands_utils_mod.addImport("config", config_mod);
    cli_commands_utils_mod.addImport("agent_client", agent_client_mod);
    cli_commands_utils_mod.addImport("cli_errors", cli_errors_mod);
    cli_commands_utils_mod.addImport("args", args_mod);
    cli_commands_utils_mod.addImport("bech32", bech32_mod);
    const cli_dispatch_mod = b.addModule("cli_dispatch", .{
        .root_source_file = b.path("src/cli/dispatch.zig"),
    });
    cli_dispatch_mod.addImport("info", info_mod);
    cli_dispatch_mod.addImport("io", io_mod);
    cli_dispatch_mod.addImport("config", config_mod);
    cli_dispatch_mod.addImport("usage", usage_mod);
    cli_dispatch_mod.addImport("args", args_mod);
    cli_dispatch_mod.addImport("cli_errors", cli_errors_mod);
    cli_dispatch_mod.addImport("cli_commands_keys", cli_commands_keys_mod);
    cli_dispatch_mod.addImport("cli_commands_repo", cli_commands_repo_mod);
    cli_dispatch_mod.addImport("cli_commands_broadcast", cli_commands_broadcast_mod);
    cli_dispatch_mod.addImport("cli_commands_minisign", cli_commands_minisign_mod);
    cli_dispatch_mod.addImport("cli_commands_utils", cli_commands_utils_mod);
    cli_dispatch_mod.addImport("cli_commands_release", cli_commands_release_mod);
    const based_mod = b.addModule("based", .{
        .root_source_file = b.path("src/based.zig"),
    });
    based_mod.addOptions("build_options", build_options);
    based_mod.addImport("log", log_mod);
    based_mod.addImport("io", io_mod);
    based_mod.addImport("info", info_mod);
    based_mod.addImport("cutil", cutil_mod);
    based_mod.addImport("secure_input", secure_input_mod);
    based_mod.addImport("bech32", bech32_mod);
    based_mod.addImport("bip340", bip340_mod);
    based_mod.addImport("ssh", ssh_mod);
    based_mod.addImport("minisign", minisign_mod);
    based_mod.addImport("keystore", keystore_mod);
    based_mod.addImport("helpers", helpers_mod);
    based_mod.addImport("toml", toml_mod);
    based_mod.addImport("config", config_mod);
    based_mod.addImport("agent_util", agent_util_mod);
    based_mod.addImport("agent_dispatch", agent_dispatch_mod);
    based_mod.addImport("agent_daemon", agent_daemon_mod);
    based_mod.addImport("agent_client", agent_client_mod);
    based_mod.addImport("agent_messages_protocol", agent_messages_protocol_mod);
    based_mod.addImport("agent_messages_control", agent_messages_control_mod);
    based_mod.addImport("agent_messages_mgmt", agent_messages_mgmt_mod);
    based_mod.addImport("agent_messages_query", agent_messages_query_mod);
    based_mod.addImport("agent_messages_sign", agent_messages_sign_mod);
    based_mod.addImport("agent_messages_verify", agent_messages_verify_mod);
    based_mod.addImport("agent_messages_ssh", agent_messages_ssh_mod);
    based_mod.addImport("nostr_websocket", nostr_websocket_mod);
    based_mod.addImport("nostr_events", nostr_events_mod);
    based_mod.addImport("nostr_relay", nostr_relay_mod);
    based_mod.addImport("nostr_broadcast", nostr_broadcast_mod);
    based_mod.addImport("nostr_blossom", nostr_blossom_mod);
    based_mod.addImport("nostr_api", nostr_api_mod);
    based_mod.addImport("args", args_mod);
    based_mod.addImport("cli_errors", cli_errors_mod);
    based_mod.addImport("cli_git", cli_git_mod);
    based_mod.addImport("cli_dispatch", cli_dispatch_mod);
    based_mod.addImport("cli_commands_keys", cli_commands_keys_mod);
    based_mod.addImport("cli_commands_repo", cli_commands_repo_mod);
    based_mod.addImport("cli_commands_release", cli_commands_release_mod);
    based_mod.addImport("cli_commands_broadcast", cli_commands_broadcast_mod);
    based_mod.addImport("cli_commands_minisign", cli_commands_minisign_mod);
    based_mod.addImport("cli_commands_utils", cli_commands_utils_mod);
    based_mod.addImport("usage", usage_mod);

    const exe = b.addExecutable(.{
        .name = "git-based",
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = true,
        .single_threaded = true,
    });
    exe.root_module.addOptions("build_options", build_options);
    exe.root_module.addImport("based", based_mod);
    exe.linkLibC();

    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    const run_step = b.step("run", "Run the app");
    run_step.dependOn(&run_cmd.step);

    const test_filters = b.option(
        []const []const u8,
        "test-filter",
        "Only run tests whose name contains this substring (can be repeated)",
    ) orelse &[_][]const u8{};

    const all_tests = b.addTest(.{
        .root_source_file = b.path("tests/all.zig"),
        .target = target,
        .optimize = optimize,
        .filters = test_filters,
    });
    all_tests.root_module.addOptions("build_options", build_options);
    all_tests.root_module.addImport("based", based_mod);

    all_tests.linkLibC();

    const run_all_tests = b.addRunArtifact(all_tests);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_all_tests.step);

    // ────────────────────────────────────────────────────────────────────────
    // Package step: create release tarball + signature + checksum
    // Project: Rebased | Binary: git-based
    // Usage: zig build package
    // ────────────────────────────────────────────────────────────────────────

    const package_step = b.step(
        "package",
        "Create release tarball (binary + source + docs) + signature + checksum",
    );

    if (optimize != .ReleaseSafe and optimize != .ReleaseFast) {
        const fail = b.addFail(
            "ERROR: zig build package is only allowed in ReleaseSafe or ReleaseFast mode.\n" ++
                "Debug or ReleaseSlow builds must not be packaged/distributed.",
        );
        package_step.dependOn(&fail.step);
    }

    // Determine if we're cross-compiling
    const is_cross_compile = !target.query.isNative();

    // Build a native executable for signing if cross-compiling
    const signing_exe = if (is_cross_compile) blk: {
        const native_exe = b.addExecutable(.{
            .name = "git-based-signer",
            .root_source_file = b.path("src/main.zig"),
            .target = b.resolveTargetQuery(.{}),
            .optimize = optimize,
            .strip = false,
            .single_threaded = true,
        });
        native_exe.root_module.addOptions("build_options", build_options);
        native_exe.root_module.addImport("based", based_mod);
        native_exe.linkLibC();
        break :blk native_exe;
    } else exe;

    // 1. Get signer key
    const signer_key = std.mem.trim(u8, b.run(&[_][]const u8{
        "sh", "-c",
        "for f in *-minisign.pub; do [ -f \"$f\" ] && basename \"$f\" " ++
            "-minisign.pub && exit 0; done; echo 'unsigned'",
    }), " \n\r\t");

    if (std.mem.eql(u8, signer_key, "unsigned")) {
        const fail = b.addFail(
            "ERROR: No minisign pubkey found (*-minisign.pub)\n" ++
                "Please generate a keypair first before packaging.",
        );
        package_step.dependOn(&fail.step);
    }

    const artifact_name = b.fmt("{s}-{s}-{s}-{s}", .{
        project_name,
        version,
        triple,
        signer_key,
    });

    // 2. Use WriteFile to stage everything
    const stage_files = b.addWriteFiles();
    const binary_dest = prefixed(b, artifact_name, binary_name) catch return;
    const src_dest = prefixed(b, artifact_name, "src") catch return;
    const tests_dest = prefixed(b, artifact_name, "tests") catch return;
    const docs_dest = prefixed(b, artifact_name, "docs") catch return;
    const readme_dest = prefixed(b, artifact_name, "README.md") catch return;
    const license_dest = prefixed(b, artifact_name, "LICENSE") catch return;
    const build_zig_dest = prefixed(b, artifact_name, "build.zig") catch return;

    // Add the binary
    _ = stage_files.addCopyFile(exe.getEmittedBin(), binary_dest);

    // Add source files/directories
    _ = stage_files.addCopyDirectory(b.path("src"), src_dest, .{});
    _ = stage_files.addCopyDirectory(b.path("tests"), tests_dest, .{});
    _ = stage_files.addCopyDirectory(b.path("docs"), docs_dest, .{});
    _ = stage_files.addCopyFile(b.path("README.md"), readme_dest);
    _ = stage_files.addCopyFile(b.path("LICENSE"), license_dest);
    _ = stage_files.addCopyFile(b.path("build.zig"), build_zig_dest);

    // 3. Create tar.xz from the staged directory
    const tar_cmd = b.addSystemCommand(&[_][]const u8{
        "tar", "-cJf",
    });
    const tarball_output = tar_cmd.addOutputFileArg(b.fmt("{s}.tar.xz", .{artifact_name}));
    tar_cmd.addArg("-C");
    tar_cmd.addDirectoryArg(stage_files.getDirectory());
    tar_cmd.addArg(".");
    tar_cmd.step.dependOn(&stage_files.step);

    // 4. Install the tarball
    const install_tar = b.addInstallFile(
        tarball_output,
        b.fmt("{s}.tar.xz", .{artifact_name}),
    );
    package_step.dependOn(&install_tar.step);

    // 5. SHA256 checksum
    const sha_cmd = b.addSystemCommand(&[_][]const u8{ "sh", "-c", "sha256sum \"$1\" > \"$2\"" });
    sha_cmd.addArg("--"); // end of options for sh
    sha_cmd.addFileArg(tarball_output);
    const sha_output = sha_cmd.addOutputFileArg(b.fmt("{s}.tar.xz.sha256", .{artifact_name}));

    const install_sha = b.addInstallFile(
        sha_output,
        b.fmt("{s}.tar.xz.sha256", .{artifact_name}),
    );
    package_step.dependOn(&install_sha.step);

    // 6. Minisign signature
    const sign_cmd = b.addRunArtifact(signing_exe);
    sign_cmd.addArg("minisign-sign");
    sign_cmd.addFileArg(tarball_output);
    sign_cmd.addArgs(&[_][]const u8{
        "-t",
        b.fmt("Signed by Rebased release {s}", .{version}),
    });
    sign_cmd.setEnvironmentVariable("BASED_ACTIVE", signer_key);

    // Note: minisign creates the .minisig file, but we can't capture it as an output
    // So we need to handle this differently
    const install_sig = b.addInstallFile(
        tarball_output.dirname().path(b, b.fmt("{s}.tar.xz.minisig", .{artifact_name})),
        b.fmt("{s}.tar.xz.minisig", .{artifact_name}),
    );
    install_sig.step.dependOn(&sign_cmd.step);
    package_step.dependOn(&install_sig.step);

    // 7. Cleanup
    const clean_step = b.step("clean-release", "Clean release artifacts");
    const clean_cmd = b.addSystemCommand(&[_][]const u8{
        "rm", "-rf", "zig-out/release",
    });
    clean_step.dependOn(&clean_cmd.step);
}

fn prefixed(b: *std.Build, base: []const u8, suffix: []const u8) ![]const u8 {
    return try std.fmt.allocPrint(b.allocator, "{s}/{s}", .{ base, suffix });
}
