const std = @import("std");
const info = @import("info");

pub const Usage = struct {
    out_file: std.fs.File,
    buffered: std.io.BufferedWriter(4096, std.fs.File.Writer),
    tty: std.io.tty.Config,

    const INDENT = struct {
        const root: usize = 0;
        const main: usize = 2;
        const category: usize = 4;
        const command: usize = 8;
    };

    const DESCRIPTION_START_COLUMN: usize = 42;

    pub fn init() Usage {
        const file = std.io.getStdOut();
        return .{
            .out_file = file,
            .buffered = std.io.bufferedWriter(file.writer()),
            .tty = std.io.tty.detectConfig(file),
        };
    }

    fn writer(self: *Usage) std.io.BufferedWriter(4096, std.fs.File.Writer).Writer {
        return self.buffered.writer();
    }

    // ──────────────────────────────────────────────────────────────
    // Safe style + color methods (only emit when supported)

    fn style(self: *Usage, sequence: []const u8) !void {
        if (self.tty != .no_color) {
            try self.writer().writeAll(sequence);
        }
    }

    pub fn reset(self: *Usage) !void {
        try self.style("\x1b[0m");
    }
    pub fn bold(self: *Usage) !void {
        try self.style("\x1b[1m");
    }
    pub fn dim(self: *Usage) !void {
        try self.style("\x1b[2m");
    }
    pub fn italic(self: *Usage) !void {
        try self.style("\x1b[3m");
    }
    pub fn underline(self: *Usage) !void {
        try self.style("\x1b[4m");
    }

    // Colors (256-color safe + basic ANSI)
    pub fn blue(self: *Usage) !void {
        try self.style("\x1b[36m");
    } // Headers
    pub fn cyan(self: *Usage) !void {
        try self.style("\x1b[35m");
    } // Alternative header
    pub fn green(self: *Usage) !void {
        try self.style("\x1b[36m");
    } // Categories
    pub fn yellow(self: *Usage) !void {
        try self.style("\x1b[37m");
    } // Command names
    pub fn red(self: *Usage) !void {
        try self.style("\x1b[93m");
    } // Important vars

    fn indent(self: *Usage, spaces: usize) !void {
        var i: usize = 0;
        while (i < spaces) : (i += 1) try self.writer().writeByte(' ');
    }

    // ──────────────────────────────────────────────────────────────
    // Data structures (unchanged)

    const Command = struct {
        name: []const u8,
        args: []const u8,
        desc: []const u8,
    };

    const Example = struct {
        command_part: []const u8,
        args_part: []const u8,
    };

    // ──────────────────────────────────────────────────────────────
    // Category printing with colors

    fn printCategory(self: *Usage, category_name: []const u8, commands: []const Command) !void {
        try self.indent(INDENT.category);
        try self.dim();
        try self.italic();
        try self.green(); // ← green categories
        try self.writer().writeAll(category_name);
        try self.reset();
        try self.writer().writeAll(":\n");

        for (commands) |cmd| {
            try self.indent(INDENT.command);

            try self.yellow(); // ← yellow command names
            try self.bold();
            try self.writer().writeAll(cmd.name);
            try self.reset();

            const args_space: usize = if (cmd.args.len > 0) 1 else 0;
            if (args_space > 0) try self.writer().writeByte(' ');
            try self.writer().writeAll(cmd.args);

            const used = INDENT.command + cmd.name.len + args_space + cmd.args.len;
            const padding = if (used < DESCRIPTION_START_COLUMN) DESCRIPTION_START_COLUMN - used else 4;

            var i: usize = 0;
            while (i < padding) : (i += 1) try self.writer().writeByte(' ');

            try self.writer().writeAll(cmd.desc);
            try self.writer().writeAll("\n");
        }

        try self.writer().writeAll("\n");
        try self.buffered.flush();
    }

    fn printExamples(self: *Usage, examples: []const Example) !void {
        for (examples) |ex| {
            try self.indent(INDENT.main);

            try self.bold();
            try self.cyan(); // ← cyan for example commands
            try self.writer().writeAll(ex.command_part);
            try self.reset();

            if (ex.args_part.len > 0) {
                try self.writer().writeByte(' ');
                try self.writer().writeAll(ex.args_part);
            }

            try self.writer().writeAll("\n");
        }

        try self.buffered.flush();
    }

    // ──────────────────────────────────────────────────────────────
    // Helpers with colors

    pub fn title(self: *Usage, text: []const u8) !void {
        try self.indent(INDENT.root);
        try self.writer().writeAll("git based — ");
        try self.bold();
        try self.cyan();
        try self.writer().writeAll(text);
        try self.reset();
        try self.writer().writeAll("\n\n");
    }

    pub fn mainHeader(self: *Usage, text: []const u8) !void {
        try self.indent(INDENT.root);
        try self.bold();
        try self.underline();
        try self.blue(); // ← blue main headers
        try self.writer().writeAll(text);
        try self.reset();
        try self.writer().writeAll(":\n");
    }

    fn alignedLine(self: *Usage, bold_part: []const u8, rest: []const u8, indent_spaces: usize) !void {
        try self.indent(indent_spaces);

        try self.bold();
        try self.yellow(); // ← yellow for keys like -h, BASED_ACTIVE
        try self.writer().writeAll(bold_part);
        try self.reset();

        const used = indent_spaces + bold_part.len;
        const padding = if (used < DESCRIPTION_START_COLUMN) DESCRIPTION_START_COLUMN - used else 4;

        var i: usize = 0;
        while (i < padding) : (i += 1) try self.writer().writeByte(' ');

        try self.writer().writeAll(rest);
        try self.writer().writeAll("\n");
    }

    // ──────────────────────────────────────────────────────────────
    // Main usage output

    pub fn printUsage(self: *Usage) !void {
        try self.title("Unify dev cryptography with your npub");

        try self.mainHeader("Usage");
        try self.alignedLine("git based <command> [options]", "", INDENT.main);
        try self.alignedLine("git based agent [args...]", "Run the based-agent daemon", INDENT.main);
        try self.alignedLine("git based -Y <args...>", "SSH signing (called by git)", INDENT.main);
        try self.writer().writeAll("\n");

        try self.mainHeader("Commands");

        const key_mgmt = [_]Command{
            .{ .name = "gen", .args = "<name> <email>", .desc = "Generate new keypair" },
            .{ .name = "add", .args = "<name> <email>", .desc = "Import existing nsec" },
            .{ .name = "del", .args = "[name]", .desc = "Delete key" },
            .{ .name = "switch", .args = "[name]", .desc = "Switch to different key or list keys" },
            .{ .name = "lock", .args = "[name]", .desc = "Lock down all open keys" },
            .{ .name = "keyname", .args = "", .desc = "Print active key name" },
            .{ .name = "email", .args = "", .desc = "Print active email" },
            .{ .name = "npub", .args = "", .desc = "Print active npub" },
            .{ .name = "nsec", .args = "", .desc = "Print active nsec" },
            .{ .name = "sshpub", .args = "", .desc = "Print active SSH pubkey" },
            .{ .name = "whoami", .args = "[--with-nsec]", .desc = "Full active key info" },
        };
        try self.printCategory("Key Management", &key_mgmt);

        const config = [_]Command{
            .{ .name = "config-shell", .args = "", .desc = "Output shell integration code" },
            .{ .name = "nip05", .args = "-d <domain> [-u <user>]", .desc = "Generate NIP-05 setup" },
        };
        try self.printCategory("Configuration", &config);

        const repo = [_]Command{
            .{ .name = "init", .args = "[--clones] [--git]", .desc = "Initialize based-repo.json" },
            .{ .name = "publish", .args = "", .desc = "Broadcast repo card (kind 30617)" },
        };
        try self.printCategory("Repository", &repo);

        const broadcasting = [_]Command{
            .{ .name = "announce", .args = "<msg> [-t tag]...", .desc = "Post announcement (kind 1)" },
            .{ .name = "alert", .args = "<msg>", .desc = "Send urgent alert" },
            .{ .name = "rfc", .args = "<title> [body]", .desc = "Post RFC/proposal" },
            .{ .name = "release", .args = "<base> <branch> <ver>", .desc = "Linear release workflow" },
        };
        try self.printCategory("Broadcasting", &broadcasting);

        const profile_files = [_]Command{
            .{ .name = "profile", .args = "[--username] [opts]...", .desc = "Update profile (kind 0)" },
            .{ .name = "blossom", .args = "<file>", .desc = "Upload to Blossom" },
            .{ .name = "minisign-pubkey", .args = "", .desc = "Show minisign pubkey" },
            .{ .name = "minisign-sign", .args = "<file>", .desc = "Sign with minisign" },
            .{ .name = "minisign-verify", .args = "<file> <key>", .desc = "Verify minisign signature" },
        };
        try self.printCategory("Profile & Files", &profile_files);

        const utils = [_]Command{
            .{ .name = "broadcast", .args = "<event.json>", .desc = "Rebroadcast saved event" },
            .{ .name = "gittr", .args = "", .desc = "Open profile on Gittr" },
            .{ .name = "config-shell", .args = "", .desc = "Output the shell setup" },
            .{ .name = "plist", .args = "", .desc = "Output the plist for MacOS" },
            .{ .name = "agent", .args = "[--foreground]", .desc = "Run the agent" },
        };
        try self.printCategory("Utilities", &utils);

        try self.mainHeader("Options");
        try self.alignedLine("-h, --help", "Show this help", INDENT.main);
        try self.alignedLine("-v, --version", "Show version", INDENT.main);
        try self.writer().writeAll("\n");

        try self.mainHeader("Environment");
        try self.alignedLine("BASED_ACTIVE", "Active key name", INDENT.main);
        try self.alignedLine("BASED_AGENT_PID", "Agent PID", INDENT.main);
        try self.alignedLine("BASED_AGENT_SOCK", "Agent domain socket", INDENT.main);
        try self.alignedLine("SSH_AUTH_SOCK", "For SSH interop", INDENT.main);
        try self.alignedLine("BASED_SHELL_SETUP", "Shell setup status", INDENT.main);
        try self.writer().writeAll("\n");

        try self.mainHeader("Files");
        try self.alignedLine("~/.based/allowed", "For git signing and ssh auth", INDENT.main);
        try self.alignedLine("~/.based/config.toml", "Configure rebased", INDENT.main);
        try self.alignedLine("~/.based/agent.sock", "Agent domain socket", INDENT.main);
        try self.alignedLine("~/.based/agent.pid", "Agent PID", INDENT.main);
        try self.alignedLine("~/.based/agent.env", "Agent env vars", INDENT.main);
        try self.alignedLine("~/.based/agent.log", "Default log location", INDENT.main);
        try self.alignedLine("~/.based/net.zsubmesh.rebased.agent", "Plist file", INDENT.main);
        try self.alignedLine("~/.based/{name}.dat", "Key file location", INDENT.main);
        try self.writer().writeAll("\n");

        try self.mainHeader("Setup");
        try self.alignedLine("eval \"$(git based config-shell)\"", "Wraps ssh commands", INDENT.main);
        try self.alignedLine("bebased", "Enable based environment", INDENT.main);
        try self.alignedLine("gowoke", "Disable based environment", INDENT.main);
        try self.writer().writeAll("\n");

        try self.buffered.flush();
    }

    pub fn printHelp(self: *Usage) !void {
        try self.printUsage();

        try self.mainHeader("Examples");

        const examples = [_]Example{
            .{ .command_part = "git based gen", .args_part = "alice alice@example.com" },
            .{ .command_part = "git based switch", .args_part = "alice" },
            .{ .command_part = "git based whoami", .args_part = "" },
            .{ .command_part = "git based init", .args_part = "--clones" },
            .{ .command_part = "git based publish", .args_part = "" },
            .{ .command_part = "git based announce", .args_part = "\"New release!\" -t release" },
            .{ .command_part = "git based profile", .args_part = "--about \"Builder and creator\"" },
        };

        try self.printExamples(&examples);
        try self.writer().writeAll("\n version: " ++ info.VERSION ++ " " ++ info.GIT_HASH ++ "\n");
        try self.writer().writeAll("\nFor more information: https://codeberg.org/zsub/rebased\n");
        try self.buffered.flush();
    }
};
