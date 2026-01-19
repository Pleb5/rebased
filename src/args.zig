// src/args.zig
// CLI Argument Parser
//
// FEATURES:
// - Flags: --help, -h, --version, -Y
// - Options: --name value, -n value
// - Multi-value: --tag a --tag b
// - Positional arguments
// - Special handling for SSH mode (-Y)
//
// USAGE:
//   var parser = ArgParser.init(allocator, args);
//   defer parser.deinit();
//
//   if (parser.hasFlag("help")) { ... }
//   const name = parser.option("name") orelse "default";
//   const tags = parser.multiOption("tag");

const std = @import("std");
const mem = std.mem;

pub const ArgParser = struct {
    allocator: mem.Allocator,
    args: []const []const u8,

    // Parsed state
    flags: std.StringHashMap(void),
    options: std.StringHashMap([]const u8),
    multi_options: std.StringHashMap([]const []const u8),
    _positionals: []const []const u8,

    // SSH mode state
    ssh_mode: bool,
    ssh_args: []const []const u8,

    pub fn init(allocator: mem.Allocator, args: []const []const u8) !ArgParser {
        var parser = ArgParser{
            .allocator = allocator,
            .args = args,
            .flags = std.StringHashMap(void).init(allocator),
            .options = std.StringHashMap([]const u8).init(allocator),
            .multi_options = std.StringHashMap([]const []const u8).init(allocator),
            ._positionals = &[_][]const u8{},
            .ssh_mode = false,
            .ssh_args = &[_][]const u8{},
        };

        try parser.parse();
        return parser;
    }

    pub fn deinit(self: *ArgParser) void {
        self.flags.deinit();
        self.options.deinit();

        // Free multi-option arrays
        var multi_iter = self.multi_options.iterator();
        while (multi_iter.next()) |entry| {
            self.allocator.free(entry.value_ptr.*);
        }
        self.multi_options.deinit();

        self.allocator.free(self._positionals);
    }

    fn parse(self: *ArgParser) !void {
        // Skip program name (args[0])
        if (self.args.len < 1) return;

        // Check for SSH mode (-Y as first arg after program name)
        if (self.args.len > 1 and mem.eql(u8, self.args[1], "-Y")) {
            self.ssh_mode = true;
            // Store all args after -Y for SSH handler
            self.ssh_args = if (self.args.len > 2) self.args[2..] else &[_][]const u8{};
            return;
        }

        var ptnls = std.ArrayList([]const u8).init(self.allocator);
        errdefer ptnls.deinit();

        var i: usize = 1; // Skip program name
        while (i < self.args.len) : (i += 1) {
            const arg = self.args[i];

            if (mem.startsWith(u8, arg, "--")) {
                // Long option
                const name = arg[2..];

                if (mem.indexOf(u8, name, "=")) |eq_pos| {
                    // --option=value
                    const opt_name = name[0..eq_pos];
                    const value = name[eq_pos + 1 ..];
                    try self.addOption(opt_name, value);
                } else if (i + 1 < self.args.len and !mem.startsWith(u8, self.args[i + 1], "-")) {
                    // --option value
                    i += 1;
                    try self.addOption(name, self.args[i]);
                } else {
                    // --flag
                    try self.flags.put(name, {});
                }
            } else if (mem.startsWith(u8, arg, "-") and arg.len > 1) {
                // Short option(s)
                const name = arg[1..];

                if (name.len == 1) {
                    // Single short option
                    if (i + 1 < self.args.len and !mem.startsWith(u8, self.args[i + 1], "-")) {
                        // -o value
                        i += 1;
                        try self.addOption(name, self.args[i]);
                    } else {
                        // -f (flag)
                        try self.flags.put(name, {});
                    }
                } else {
                    // Multiple short flags: -abc → -a -b -c
                    for (name) |c| {
                        const flag_str = &[_]u8{c};
                        try self.flags.put(flag_str, {});
                    }
                }
            } else {
                // Positional argument
                try ptnls.append(arg);
            }
        }

        self._positionals = try ptnls.toOwnedSlice();
    }

    fn addOption(self: *ArgParser, name: []const u8, value: []const u8) !void {
        // Check if this option already exists
        if (self.options.get(name)) |_| {
            // Convert to multi-option
            const existing = self.options.get(name).?;
            var values = std.ArrayList([]const u8).init(self.allocator);
            try values.append(existing);
            try values.append(value);

            try self.multi_options.put(name, try values.toOwnedSlice());
            _ = self.options.remove(name);
        } else if (self.multi_options.get(name)) |existing_values| {
            // Already a multi-option, add to it
            var values = std.ArrayList([]const u8).init(self.allocator);
            try values.appendSlice(existing_values);
            try values.append(value);

            self.allocator.free(existing_values);
            try self.multi_options.put(name, try values.toOwnedSlice());
        } else {
            // First occurrence
            try self.options.put(name, value);
        }
    }

    /// Check if a flag is present (e.g., --help, -h)
    pub fn hasFlag(self: *const ArgParser, name: []const u8) bool {
        return self.flags.contains(name);
    }

    /// Get single option value (e.g., --name value)
    pub fn option(self: *const ArgParser, name: []const u8) ?[]const u8 {
        return self.options.get(name);
    }

    pub fn multiOption(self: *const ArgParser, names: anytype) ![]const []const u8 {
        const T = @TypeOf(names);
        const type_info = @typeInfo(T);

        var result = std.ArrayList([]const u8).init(self.allocator);

        switch (type_info) {
            .pointer => {
                // Single string case: "mention"
                if (self.multi_options.get(names)) |values| {
                    try result.appendSlice(values);
                }
                if (self.option(names)) |value| {
                    try result.append(value);
                }
            },
            .@"struct" => |struct_info| {
                // Tuple case: .{"mention", "m"}
                if (struct_info.is_tuple) {
                    inline for (names) |name| {
                        if (self.multi_options.get(name)) |values| {
                            try result.appendSlice(values);
                        }
                        if (self.option(name)) |value| {
                            try result.append(value);
                        }
                    }
                }
            },
            else => {},
        }

        return try result.toOwnedSlice();
    }

    /// Get positional arguments
    pub fn positional(self: *const ArgParser, index: usize) ?[]const u8 {
        if (index >= self._positionals.len) return null;
        return self._positionals[index];
    }

    /// Get all positional arguments
    pub fn positionals(self: *const ArgParser) []const []const u8 {
        return self._positionals;
    }

    /// Get positional argument count
    pub fn positionalCount(self: *const ArgParser) usize {
        return self._positionals.len;
    }

    /// Check if in SSH signing mode
    pub fn isSshMode(self: *const ArgParser) bool {
        return self.ssh_mode;
    }

    /// Get SSH mode arguments (everything after -Y)
    pub fn sshArgs(self: *const ArgParser) []const []const u8 {
        return self.ssh_args;
    }
};
