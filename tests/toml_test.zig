const std = @import("std");
const mem = std.mem;

const based = @import("based");
const Parser = based.toml.Parser;

test "ut:toml:01 parse empty TOML" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "";
    var doc = try Parser.parse(allocator, toml);
    defer doc.deinit();

    try testing.expect(doc.root.entries.len == 0);
    try testing.expect(doc.root.name.len == 0);
}

test "ut:toml:02 parse simple key-value" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "key = \"value\"";
    var doc = try Parser.parse(allocator, toml);
    defer doc.deinit();

    try testing.expectEqualStrings("value", doc.root.getString("key").?);
}

test "ut:toml:03 parse table with key-value" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "[section]\nkey = \"value\"";
    var doc = try Parser.parse(allocator, toml);
    defer doc.deinit();

    const section = doc.root.getTable("section").?;
    try testing.expectEqualStrings("section", section.name);
    try testing.expectEqualStrings("value", section.getString("key").?);
}

test "ut:toml:04 parse array" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "arr = [\"one\", \"two\"]";
    var doc = try Parser.parse(allocator, toml);
    defer doc.deinit();

    const arr = doc.root.getArray("arr").?;
    try testing.expect(arr.len == 2);
    try testing.expectEqualStrings("one", arr[0]);
    try testing.expectEqualStrings("two", arr[1]);
}

test "ut:toml:05 parse empty array" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "arr = []";
    var doc = try Parser.parse(allocator, toml);
    defer doc.deinit();

    const arr = doc.root.getArray("arr").?;
    try testing.expect(arr.len == 0);
}

test "ut:toml:06 parse with trailing comment and no newline" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "key = \"value\" # comment at end";
    var doc = try Parser.parse(allocator, toml);
    defer doc.deinit();

    try testing.expectEqualStrings("value", doc.root.getString("key").?);
}

test "ut:toml:07 parse with trailing whitespace and comments" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "key = \"value\"\n\n # comment\n \n";
    var doc = try Parser.parse(allocator, toml);
    defer doc.deinit();

    try testing.expectEqualStrings("value", doc.root.getString("key").?);
}

test "ut:toml:08 error on unfinished string (EOF)" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "key = \"unfinished";
    const result = Parser.parse(allocator, toml);
    try testing.expectError(error.UnexpectedEof, result);
}

test "ut:toml:09 error on unfinished array (EOF)" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "arr = [\"one\", \"two\"";
    const result = Parser.parse(allocator, toml);
    try testing.expectError(error.UnexpectedEof, result);
}

test "ut:toml:10 error on unfinished table header (EOF)" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "[section";
    const result = Parser.parse(allocator, toml);
    try testing.expectError(error.UnexpectedEof, result);
}

test "ut:toml:11 error on garbage after key/val pair" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const toml = "key = \"value\" garbage";
    const result = Parser.parse(allocator, toml);
    try testing.expectError(error.UnexpectedEof, result);
}
