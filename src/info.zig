// src/info.zig
//! Central place for build-time information (version, platform, etc.)
//! Use this instead of importing build_options everywhere.

const build_options = @import("build_options");

// ── Version ────────────────────────────────────────────────────────────────
pub const VERSION: []const u8 = build_options.version;

// Optional: more structured version info (you can expand this later)
pub const Version = struct {
    full: []const u8 = VERSION,
    // Add parsing logic if you ever need major/minor/patch numbers
};

pub const GIT_HASH: []const u8 = build_options.git_hash;

pub const IS_DEBUG = build_options.is_debug;
pub const IS_RELEASE = build_options.is_release;
pub const IS_SAFE = build_options.is_safe;

// ── Platform / OS / Architecture ───────────────────────────────────────────
pub const OS_TAG = build_options.os_tag;
pub const CPU_ARCH = build_options.cpu_arch;

// Boolean helpers (most commonly used)
pub const IS_WINDOWS = build_options.is_windows;
pub const IS_LINUX = build_options.is_linux;
pub const IS_MACOS = build_options.is_macos;
pub const IS_FREEBSD = build_options.is_freebsd;
pub const IS_UNIX = build_options.is_unix;

// String version of platform (nice for logging, user-facing output, etc.)
pub const PLATFORM: []const u8 = switch (OS_TAG) {
    .linux => "linux",
    .windows => "windows",
    .macos => "macos",
    .freebsd => "freebsd",
    else => @tagName(OS_TAG),
};

// Optional: full target triple string
pub const TARGET_TRIPLE: []const u8 = build_options.target_triple;
