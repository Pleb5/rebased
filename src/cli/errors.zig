// CLI Error Messages - User-friendly error handling
//
// Provides consistent, helpful error messages that match the Python CLI style.
// Maps technical errors to actionable user guidance.

const std = @import("std");
const io = @import("io");
const agent = @import("agent_client");

// Core domain / business logic errors (application-specific logic)
pub const DomainError = error{
    NoActiveKey,
    KeyNotFound,
    KeyAlreadyExists,
    NotInRepo,
    PinMismatch,
    InvalidArgs,
    RepoCardNotFound,
    AgentNotRunning,
    OperationCanceled,
    VerificationFailed,
};

pub const NostrError = error{
    InvalidContentType,
    InvalidCreatedAtType,
    InvalidIdHex,
    InvalidIdLength,
    InvalidIdType,
    InvalidKindType,
    InvalidPubkeyHex,
    InvalidPubkeyType,
    InvalidSignatureHex,
    InvalidSignatureLength,
    InvalidSignatureType,
    InvalidTagFormat,
    InvalidTagItemType,
    InvalidTagsType,
    MissingContentField,
    MissingCreatedAtField,
    MissingIdField,
    MissingKindField,
    MissingPubkeyField,
    MissingSignatureField,
    MissingTagsField,
};

// Cryptographic / key format & loading errors
pub const KeyError = error{
    InvalidPubkey,
    InvalidNpub,
    FailedToDecodePubkey,
    InvalidPubkeyLength,
    KeyAlreadyLoaded,
    PinIncorrect,
};

// Data validation / parsing / format errors
pub const ValidationError = error{
    LengthMismatch,
    MessageTooLarge,
    MessageTooLong,
    MissingField,
    NameInvalid,
    NameTooLong,
    EmailInvalid,
    EmailTooLong,
    InvalidBech32,
    InvalidCharacter,
    InvalidEnumTag,
    InvalidHash,
    InvalidKeyFormat,
    InvalidMessage,
    InvalidNumber,
    InvalidUtf8,
    InvalidWtf8,
    Overflow,
    ValueTooLong,
    SyntaxError,
    UnexpectedEndOfInput,
    UnexpectedToken,
    UnknownField,
    UnknownMessageType,
    WrongMessageType,
    DuplicateField,
    IncompleteFrame,
    IncompleteMessage,
    UnknownName,
};

// Git / repository / git tooling errors
pub const GitError = error{
    BranchNotFound,
    GitStatusFailed,
    MergeBaseFailed,
    RefNotFound,
    NotLinear,
    NothingToRelease,
    GitLogFailed,
    RevParseFailed,
    UnsignedCommits,
    CheckoutFailed,
    FastForwardFailed,
    TagCreationFailed,
    GitInitFailed,
    CurrentWorkingDirectoryUnlinked,
};

// I/O, filesystem, permissions & resource errors
pub const IoError = error{
    AccessDenied,
    BrokenPipe,
    ConnectionResetByPeer,
    DeviceBusy,
    DiskQuota,
    FileTooBig,
    InputOutput,
    InvalidArgument,
    LockViolation,
    NoDevice,
    NoSpaceLeft,
    NotOpenForWriting,
    OperationAborted,
    OutOfMemory,
    ProcessNotFound,
    SystemResources,
    WouldBlock,
    FileBusy,
    FileLocksNotSupported,
    FileNotFound,
    FileSystem,
    IsDir,
    NotDir,
    NotLink,
    NotOpenForReading,
    NotSupported,
    OperationFailed,
    PathAlreadyExists,
    PermissionDenied,
    PipeBusy,
    ReadOnlyFileSystem,
    SharingViolation,
    SymLinkLoop,
    Unseekable,
    StreamTooLong,
    StdoutStreamTooLong,
    StderrStreamTooLong,
    ResourceLimitReached,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    LinkQuotaExceeded,
    BadPathName,
    BufferTooSmall,
    BufferUnderrun,
    InvalidPath,
};

// Network / socket / connection errors
pub const NetworkError = error{
    AddressFamilyNotSupported,
    AddressInUse,
    AddressNotAvailable,
    ConnectionPending,
    ConnectionRefused,
    ConnectionTimedOut,
    NetworkNotFound,
    NetworkUnreachable,
    NetworkSubsystemFailed,
    ProtocolFamilyNotAvailable,
    ProtocolNotSupported,
    ServerError,
    SocketNotConnected,
    SocketTypeNotSupported,
};

// Process / execution / environment errors
pub const ProcessError = error{
    InvalidExe,
    InvalidHandle,
    InvalidName,
    InvalidProcessGroupId,
    InvalidUserId,
    ProcessAlreadyExec,
    WaitAbandoned,
    WaitTimeOut,
    AntivirusInterference,
    InvalidBatchScriptArg,
    UnrecognizedVolume,
};

// Catch-all / unexpected / generic / rare errors
pub const UnexpectedError = error{
    Unexpected,
    Canceled,
    DecryptionFailed,
    IoError, // generic I/O fallback
};

// ────────────────────────────────────────────────────────────────
// The final public error set for command functions
pub const CliError = (DomainError ||
    NostrError ||
    KeyError ||
    ValidationError ||
    GitError ||
    IoError ||
    NetworkError ||
    ProcessError ||
    UnexpectedError);

/// Print error message and guidance to stderr
pub fn printError(err: anyerror, context: ?[]const u8) void {
    io.print("Error: ", .{}) catch {};

    if (context) |ctx| {
        io.eprint("{s}: ", .{ctx}) catch {};
    }

    switch (err) {
        CliError.NoActiveKey => {
            io.eprint("No active key found. NOT BASED!\n\n", .{}) catch {};
            io.eprint("Get started:\n", .{}) catch {};
            io.eprint("  git based gen default    # generate a new keypair\n", .{}) catch {};
        },

        CliError.KeyNotFound => {
            if (context) |name| {
                io.eprint("Key '{s}' not found.\n", .{name}) catch {};
            } else {
                io.eprint("Key not found.\n", .{}) catch {};
            }
            io.eprint("Run 'git based gen' or 'git based switch' to set one up.\n", .{}) catch {};
        },

        CliError.KeyAlreadyExists => {
            if (context) |name| {
                io.eprint("Key '{s}' already exists.\n", .{name}) catch {};
            } else {
                io.eprint("Key already exists.\n", .{}) catch {};
            }
            io.eprint("Choose a different name or use 'git based switch'.\n", .{}) catch {};
        },

        CliError.NotInRepo => {
            io.eprint("This command must be run inside a git repository.\n", .{}) catch {};
        },

        CliError.PinMismatch => {
            io.eprint("PIN verification failed — the two entries did not match.\n", .{}) catch {};
            io.eprint("Key file has been deleted for security.\n", .{}) catch {};
        },

        CliError.InvalidArgs => {
            io.eprint("Invalid arguments.\n", .{}) catch {};
            io.eprint("Use --help for usage information.\n", .{}) catch {};
        },

        CliError.RepoCardNotFound => {
            io.eprint("No based-repo.json found — run 'git based init' first.\n", .{}) catch {};
        },

        CliError.AgentNotRunning => {
            io.eprint("Agent is not running.\n\n", .{}) catch {};
            io.eprint("Start the agent:\n", .{}) catch {};
            io.eprint("  eval \"$(git based config-shell)\"\n", .{}) catch {};
            io.eprint("  bebased\n", .{}) catch {};
        },

        CliError.OperationCanceled => {
            io.eprint("Operation canceled.\n", .{}) catch {};
        },

        error.PinIncorrect => {
            io.eprint("Incorrect PIN.\n", .{}) catch {};
            io.eprint("This is usually due to an incorrect PIN.\n", .{}) catch {};
        },

        error.DecryptionFailed => {
            io.eprint("Failed to decrypt key — wrong PIN?\n", .{}) catch {};
        },

        error.FileNotFound => {
            io.eprint("Agent Not Running.\n", .{}) catch {};
        },

        else => {
            io.eprint("{}\n", .{err}) catch {};
        },
    }
}

/// Print warning message
pub fn printWarning(message: []const u8) void {
    io.eprint("WARNING: {s}\n", .{message}) catch {};
}

/// Print success message
pub fn printSuccess(message: []const u8) void {
    io.print("✓ {s}\n", .{message}) catch {};
}

/// Print info message
pub fn printInfo(message: []const u8) void {
    io.print("{s}\n", .{message}) catch {};
}

/// Check if key file exists
pub fn keyExists(allocator: std.mem.Allocator, based_dir: []const u8, name: []const u8) !bool {
    const key_path = try std.fmt.allocPrint(allocator, "{s}/{s}.dat", .{ based_dir, name });
    defer allocator.free(key_path);

    std.fs.cwd().access(key_path, .{}) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };

    return true;
}

/// Get active key from environment or error
pub fn getActiveKey() ![]const u8 {
    if (std.posix.getenv("BASED_ACTIVE")) |active| {
        return active;
    }
    printError(CliError.NoActiveKey, null);
    return error.NoActiveKey;
}

/// Check if inside a git repository
pub fn insideRepo(soft: bool) !void {
    const result = std.process.Child.run(.{
        .allocator = std.heap.page_allocator,
        .argv = &.{ "git", "rev-parse", "--is-inside-work-tree" },
    }) catch {
        if (!soft) {
            printError(CliError.NotInRepo, null);
        }
        return error.NotInRepo;
    };
    defer std.heap.page_allocator.free(result.stdout);
    defer std.heap.page_allocator.free(result.stderr);

    if (result.term.Exited != 0) {
        if (!soft) {
            printError(CliError.NotInRepo, null);
        }
        return error.NotInRepo;
    }
}

/// Print shell setup reminder
pub fn checkShellSetup() void {
    if (std.posix.getenv("BASED_SHELL_SETUP")) |setup| {
        if (std.mem.eql(u8, setup, "TRUE")) {
            return; // Already set up
        }
    }
    io.print("\nFor seamless key switching (recommended):\n", .{}) catch {};
    io.print("Add this to your ~/.bashrc, ~/.zshrc, or shell rc file:\n\n", .{}) catch {};
    io.print("  eval $(git based config-shell)\n\n", .{}) catch {};
    io.print("This wrapper automatically sets BASED_ACTIVE on switch/gen/add.\n", .{}) catch {};
}
