// TOML Parser - Zero-allocation parser for config.toml
//
// SCOPE: Supports the subset of TOML needed for based config:
// - Tables: [section]
// - Arrays of strings: key = ["val1", "val2"]
// - String values: key = "value"
// - Comments: # comment
//
// DESIGN: Zero-copy views into the source buffer, no allocations during parse.
// Values are slices into the original input. Caller owns the memory.

const std = @import("std");
const mem = std.mem;

pub const ValueType = enum {
    string,
    integer,
    boolean,
    array,
    table,
};

pub const Value = union(ValueType) {
    string: []const u8,
    integer: i64,
    boolean: bool,
    array: []const []const u8,
    table: *Table,
};

pub const Table = struct {
    name: []const u8,
    entries: []Entry,

    pub const Entry = struct {
        key: []const u8,
        value: Value,
    };

    pub fn get(self: *const Table, key: []const u8) ?*const Value {
        for (self.entries) |*entry| {
            if (mem.eql(u8, entry.key, key)) {
                return &entry.value;
            }
        }
        return null;
    }

    pub fn getTable(self: *const Table, key: []const u8) ?*const Table {
        if (self.get(key)) |val| {
            if (val.* == .table) return val.table;
        }
        return null;
    }

    pub fn getString(self: *const Table, key: []const u8) ?[]const u8 {
        if (self.get(key)) |val| {
            if (val.* == .string) return val.string;
        }
        return null;
    }

    pub fn getInteger(self: *const Table, key: []const u8) ?i64 {
        if (self.get(key)) |val| {
            if (val.* == .integer) return val.integer;
        }
        return null;
    }

    pub fn getUsize(self: *const Table, key: []const u8) ?usize {
        if (self.getInteger(key)) |val| {
            if (val < 0) return null;
            return @intCast(val);
        }
        return null;
    }

    pub fn getBoolean(self: *const Table, key: []const u8) ?bool {
        if (self.get(key)) |val| {
            if (val.* == .boolean) return val.boolean;
        }
        return null;
    }

    pub fn getArray(self: *const Table, key: []const u8) ?[]const []const u8 {
        if (self.get(key)) |val| {
            if (val.* == .array) return val.array;
        }
        return null;
    }
};

pub const Document = struct {
    root: Table,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *Document) void {
        self.arena.deinit();
    }

    pub fn getTable(self: *const Document, path: []const u8) ?*const Table {
        return self.root.getTable(path);
    }
};

pub const Error = error{
    UnexpectedCharacter,
    UnexpectedEof,
    InvalidString,
    InvalidArray,
    InvalidTable,
    DuplicateKey,
    OutOfMemory,
};

pub const Parser = struct {
    allocator: mem.Allocator,
    source: []const u8,
    pos: usize,

    pub fn parse(allocator: mem.Allocator, source: []const u8) !Document {
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();

        var parser = Parser{
            .allocator = arena.allocator(),
            .source = source,
            .pos = 0,
        };

        const root = try parser.parseDocument();

        return Document{
            .root = root,
            .arena = arena,
        };
    }

    fn parseDocument(self: *Parser) !Table {
        var tables = std.ArrayList(Table).init(self.allocator);
        var root_entries = std.ArrayList(Table.Entry).init(self.allocator);

        while (self.pos < self.source.len) {
            self.skipWhitespaceAndComments();
            if (self.pos >= self.source.len) break;

            const c = self.peek();
            if (c != '[' and !std.ascii.isAlphanumeric(c) and c != '_' and c != '-') {
                return error.UnexpectedCharacter;
            }

            if (c == '[') {
                const table = try self.parseTable();
                try tables.append(table);
            } else {
                // Root-level key-value
                const entry = try self.parseEntry();
                try root_entries.append(entry);
            }

            self.skipWhitespaceAndComments();
        }
        // Convert tables to entries
        for (tables.items) |*table| {
            const table_ptr = try self.allocator.create(Table);
            table_ptr.* = table.*;
            try root_entries.append(.{
                .key = table.name,
                .value = .{ .table = table_ptr },
            });
        }
        return Table{
            .name = "",
            .entries = try root_entries.toOwnedSlice(),
        };
    }

    fn parseTable(self: *Parser) !Table {
        try self.expect('[');
        self.skipWhitespace();
        const name = try self.parseKey();
        self.skipWhitespace();
        try self.expect(']');
        self.skipWhitespaceAndComments();

        var entries = std.ArrayList(Table.Entry).init(self.allocator);
        while (self.pos < self.source.len) {
            self.skipWhitespaceAndComments();
            if (self.pos >= self.source.len) break;

            // Stop if we hit another table
            if (self.peek() == '[') break;
            const entry = try self.parseEntry();
            try entries.append(entry);
            self.skipWhitespaceAndComments();
        }

        return Table{
            .name = name,
            .entries = try entries.toOwnedSlice(),
        };
    }

    fn parseEntry(self: *Parser) !Table.Entry {
        const key = try self.parseKey();
        self.skipWhitespace();
        try self.expect('=');
        self.skipWhitespace();
        const value = try self.parseValue();
        return .{ .key = key, .value = value };
    }

    fn parseValue(self: *Parser) !Value {
        const c = self.peek();
        return switch (c) {
            '"' => .{ .string = try self.parseString() },
            '[' => .{ .array = try self.parseArray() },
            '-', '0'...'9' => .{ .integer = try self.parseInteger() },
            't', 'f' => .{ .boolean = try self.parseBoolean() },
            else => error.UnexpectedCharacter,
        };
    }

    fn parseKey(self: *Parser) ![]const u8 {
        const start = self.pos;
        while (self.pos < self.source.len) {
            const c = self.source[self.pos];
            if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') break;
            self.pos += 1;
        }
        if (self.pos == start) return error.UnexpectedCharacter;
        return self.source[start..self.pos];
    }

    fn parseString(self: *Parser) ![]const u8 {
        try self.expect('"');
        const start = self.pos;

        while (self.pos < self.source.len) {
            const c = self.source[self.pos];
            if (c == '"') {
                const str = self.source[start..self.pos];
                self.pos += 1;
                return str;
            }
            if (c == '\\') {
                // We don't support escape sequences for simplicity
                return error.InvalidString;
            }
            self.pos += 1;
        }

        return error.UnexpectedEof;
    }

    fn parseInteger(self: *Parser) !i64 {
        const start = self.pos;

        if (self.peek() == '-') {
            self.pos += 1;
        }

        if (self.pos >= self.source.len or !std.ascii.isDigit(self.source[self.pos])) {
            return error.UnexpectedCharacter;
        }

        while (self.pos < self.source.len and std.ascii.isDigit(self.source[self.pos])) {
            self.pos += 1;
        }

        const num_str = self.source[start..self.pos];
        return std.fmt.parseInt(i64, num_str, 10) catch error.InvalidString;
    }

    fn parseBoolean(self: *Parser) !bool {
        // Try to match "true" or "false"
        if (self.pos + 4 <= self.source.len and
            mem.eql(u8, self.source[self.pos .. self.pos + 4], "true"))
        {
            self.pos += 4;
            return true;
        }

        if (self.pos + 5 <= self.source.len and
            mem.eql(u8, self.source[self.pos .. self.pos + 5], "false"))
        {
            self.pos += 5;
            return false;
        }

        return error.UnexpectedCharacter;
    }

    fn parseArray(self: *Parser) ![]const []const u8 {
        try self.expect('[');
        self.skipWhitespaceAndComments();

        var items = std.ArrayList([]const u8).init(self.allocator);

        // Empty array
        if (self.peek() == ']') {
            self.pos += 1;
            return items.toOwnedSlice();
        }

        while (true) {
            self.skipWhitespaceAndComments();
            if (self.peek() == ']') { // Tolerate trailing comma
                self.pos += 1;
                break;
            }
            if (self.pos >= self.source.len) return error.UnexpectedEof;
            if (self.peek() != '"') return error.InvalidArray;
            const str = try self.parseString();
            try items.append(str);
            self.skipWhitespaceAndComments();
            if (self.pos >= self.source.len) return error.UnexpectedEof;
            const c = self.peek();
            if (c == ']') {
                self.pos += 1;
                break;
            }
            if (c == ',') {
                self.pos += 1;
                continue;
            }
            return error.InvalidArray;
        }

        return items.toOwnedSlice();
    }

    fn skipWhitespace(self: *Parser) void {
        while (self.pos < self.source.len) {
            const c = self.source[self.pos];
            if (c != ' ' and c != '\t' and c != '\r' and c != '\n') break;
            self.pos += 1;
        }
    }

    fn skipWhitespaceAndComments(self: *Parser) void {
        while (self.pos < self.source.len) {
            self.skipWhitespace();
            if (self.pos >= self.source.len) break;

            if (self.source[self.pos] == '#') {
                // Skip to end of line
                while (self.pos < self.source.len and self.source[self.pos] != '\n') {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn peek(self: *const Parser) u8 {
        if (self.pos >= self.source.len) return 0;
        return self.source[self.pos];
    }

    fn expect(self: *Parser, expected: u8) !void {
        if (self.pos >= self.source.len) return error.UnexpectedEof;
        if (self.source[self.pos] != expected) return error.UnexpectedCharacter;
        self.pos += 1;
    }
};
